// SPDX-License-Identifier: MIT OR Apache-2.0
// Non-normative live observability & metrics dashboard backend for ViNetwork (ADR-0007 §Scope, D11).
// Zero external npm dependencies: uses Node built-in `node:http`, `node:net`, `node:child_process`, `node:fs`.
//
// Connects directly to a running `vn-server`'s local management Unix socket (`<data-dir>/run/mgmt/mgmt.sock`)
// using the `vn-mgmt` JSON Lines protocol (`status`, `top`, `sessions`, `leases`, `partitions`), tracks real-time
// node creation / readiness / restarts / removals, exposes Prometheus `/metrics`, and streams live SSE to the UI.
//
// Usage:
//   node sdk/mgmt/dashboard/server.ts --data-dir ./tmp-live-world --port 8787

import { execFile, spawn, type ChildProcess } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export interface ChildStatus {
  name: string;
  roles: string[];
  domain: string;
  pid: number | null;
  state: string;
  restarts: number;
}

export interface StatusReport {
  world: string;
  profile: string;
  version: string;
  mode: string;
  public: boolean;
  uptime_s: number;
  tick: number;
  sessions: number;
  capacity: number;
  reservations: number;
  waitlist: number;
  children: ChildStatus[];
}

export interface TopRow {
  kind: string;
  name: string;
  cpu_permille: number;
  mem_bytes: number;
  tick_p50_us?: number | null;
  tick_p99_us?: number | null;
  entities?: number | null;
  sessions?: number | null;
}

export interface ProcSample {
  cpu_permille: number;
  mem_bytes: number;
}

/** Samples real OS CPU (per-mille of one core) and RSS memory (bytes) for PIDs via POSIX `ps` (macOS & Linux). */
export function sampleOsProcesses(pids: number[]): Promise<Map<number, ProcSample>> {
  return new Promise((resolvePromise) => {
    const valid = pids.filter((p) => Number.isInteger(p) && p > 0);
    if (valid.length === 0) {
      resolvePromise(new Map());
      return;
    }
    execFile(
      "ps",
      ["-o", "pid=,pcpu=,rss=", "-p", valid.join(",")],
      { timeout: 1000 },
      (err, stdout) => {
        const out = new Map<number, ProcSample>();
        if (err || !stdout) {
          resolvePromise(out);
          return;
        }
        for (const rawLine of stdout.split("\n")) {
          const parts = rawLine.trim().split(/\s+/);
          if (parts.length < 3) continue;
          const pid = Number(parts[0]);
          const pcpu = Number(parts[1]);
          const rssKb = Number(parts[2]);
          if (Number.isFinite(pid) && Number.isFinite(pcpu) && Number.isFinite(rssKb)) {
            out.set(pid, {
              cpu_permille: Math.max(0, Math.round(pcpu * 10)),
              mem_bytes: Math.max(0, Math.round(rssKb * 1024)),
            });
          }
        }
        resolvePromise(out);
      },
    );
  });
}

export interface TopReport {
  rows: TopRow[];
}

export interface CellLeaseInfo {
  cell: number;
  auth_space: number;
  holder_node: number;
  lease_epoch: number;
  expires_in_ms: number;
  bounds_m?: [number, number, number, number] | null;
  layer?: number | null;
}

export interface LeaseReport {
  cells: CellLeaseInfo[];
  fenced: unknown[];
}

export interface LiveTopologySummary {
  active_cells: number;
  layers_open: number[];
  holders: number[];
  splits_detected: number;
  layers_opened_detected: number;
  migrations_detected: number;
}

export interface LifecycleEvent {
  id: number;
  at_ms: number;
  kind:
    | "server_connected"
    | "server_disconnected"
    | "node_created"
    | "node_state_changed"
    | "node_restarted"
    | "node_removed"
    | "live_cell_split"
    | "live_layer_opened"
    | "live_cell_migrated"
    | "live_cell_created"
    | "live_cell_removed"
    | "stress_event"
    | "bots_wave";
  name: string;
  domain?: string;
  detail: string;
}

export interface HistoryPoint {
  at_ms: number;
  sessions: number;
  tick: number;
  tick_hz: number;
  nodes_total: number;
  nodes_ready: number;
  cpu_total_pct: number;
  mem_total_mb: number;
}

export interface StressSample {
  sec: number;
  online: number;
  connects: number;
  disconnects: number;
  handoffs: number;
  node_migrations: number;
  layers: number;
  cells: number;
  voice_checks: number;
  voice_leaks: number;
  step_ms: number;
  event: string;
}

/** Diffs previous vs current child snapshots to emit live creation, state, restart, and removal events. */
export function diffChildren(
  prev: Map<string, ChildStatus>,
  nextChildren: ChildStatus[],
  atMs: number,
  nextEventId: () => number,
): LifecycleEvent[] {
  const events: LifecycleEvent[] = [];
  const nextNames = new Set<string>();
  for (const c of nextChildren) {
    nextNames.add(c.name);
    const old = prev.get(c.name);
    if (!old) {
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "node_created",
        name: c.name,
        domain: c.domain,
        detail: `spawned [${c.roles.join(", ")}] pid=${c.pid ?? "-"} state=${c.state}`,
      });
    } else {
      if (c.restarts > old.restarts || (old.pid !== null && c.pid !== null && old.pid !== c.pid)) {
        events.push({
          id: nextEventId(),
          at_ms: atMs,
          kind: "node_restarted",
          name: c.name,
          domain: c.domain,
          detail: `restarted pid ${old.pid ?? "-"} -> ${c.pid ?? "-"} (total restarts=${c.restarts})`,
        });
      }
      if (old.state !== c.state) {
        events.push({
          id: nextEventId(),
          at_ms: atMs,
          kind: "node_state_changed",
          name: c.name,
          domain: c.domain,
          detail: `state ${old.state} -> ${c.state}`,
        });
      }
    }
  }
  for (const [name, old] of prev.entries()) {
    if (!nextNames.has(name)) {
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "node_removed",
        name,
        domain: old.domain,
        detail: `node stopped / removed (last pid=${old.pid ?? "-"})`,
      });
    }
  }
  return events;
}

/**
 * Diffs consecutive live `vn-server` `leases` snapshots (from `mgmt.sock` / mTLS `MapMirror`) to emit
 * real Cell split, dynamic Layer open, Cell migration, and Cell lifecycle events.
 */
export function diffLeases(
  prev: Map<number, CellLeaseInfo>,
  nextCells: CellLeaseInfo[],
  atMs: number,
  nextEventId: () => number,
): { events: LifecycleEvent[]; splits: number; layersOpened: number; migrations: number } {
  const events: LifecycleEvent[] = [];
  let splits = 0;
  let layersOpened = 0;
  let migrations = 0;

  if (prev.size === 0) {
    return { events, splits, layersOpened, migrations };
  }

  const nextById = new Map<number, CellLeaseInfo>();
  for (const c of nextCells) nextById.set(c.cell, c);

  const prevLayers = new Set<number>();
  for (const c of prev.values()) prevLayers.add(c.layer ?? 0);

  const added: CellLeaseInfo[] = [];
  const removed: CellLeaseInfo[] = [];
  for (const c of nextCells) {
    if (!prev.has(c.cell)) added.push(c);
  }
  for (const old of prev.values()) {
    if (!nextById.has(old.cell)) removed.push(old);
  }

  // Detect real OpenRaft Cell splits: both immediate (parent removed in same poll) and zero-loss make-before-break
  // (2+ newly added strictly smaller higher-id child cells inside a parent that is still draining its lease).
  // Sort candidate parents smallest-area-first so cascading splits match their immediate parent before grandparents.
  const splitAccounted = new Set<number>();
  const removedAccounted = new Set<number>();
  const removedIds = new Set<number>(removed.map((r) => r.cell));
  const candidateParents = [...prev.values()]
    .filter((p) => p.bounds_m != null)
    .sort((a, b) => {
      const [ax0, ay0, ax1, ay1] = a.bounds_m!;
      const [bx0, by0, bx1, by1] = b.bounds_m!;
      const areaA = Math.abs(ax1 - ax0) * Math.abs(ay1 - ay0);
      const areaB = Math.abs(bx1 - bx0) * Math.abs(by1 - by0);
      if (areaA !== areaB) return areaA - areaB;
      return b.cell - a.cell;
    });
  for (const parent of candidateParents) {
    const [px0, py0, px1, py1] = parent.bounds_m!;
    const pArea = Math.abs(px1 - px0) * Math.abs(py1 - py0);
    const pLayer = parent.layer ?? 0;
    const isRemoved = removedIds.has(parent.cell);
    const children = added.filter((child) => {
      if (splitAccounted.has(child.cell)) return false;
      if (!child.bounds_m || (child.layer ?? 0) !== pLayer) return false;
      if (child.cell <= parent.cell) return false;
      const [cx0, cy0, cx1, cy1] = child.bounds_m;
      const inside = cx0 >= px0 - 1 && cy0 >= py0 - 1 && cx1 <= px1 + 1 && cy1 <= py1 + 1;
      if (!inside) return false;
      const cArea = Math.abs(cx1 - cx0) * Math.abs(cy1 - cy0);
      return isRemoved ? cArea <= pArea : cArea < pArea - 1;
    });
    if (children.length >= 2) {
      splits++;
      if (isRemoved) removedAccounted.add(parent.cell);
      for (const ch of children) splitAccounted.add(ch.cell);
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "live_cell_split",
        name: `cell-${parent.cell}`,
        domain: "core",
        detail: `REAL vn-server OpenRaft split${isRemoved ? "" : " (draining parent)"} -> [${children.map((x) => `c${x.cell}@n${x.holder_node}`).join(", ")}] (L${pLayer})`,
      });
    }
  }

  // Detect new layers opened dynamically (layer > 0 not previously present).
  const openedLayers = new Set<number>();
  for (const c of added) {
    const l = c.layer ?? 0;
    if (l > 0 && !prevLayers.has(l) && !openedLayers.has(l)) {
      openedLayers.add(l);
      layersOpened++;
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "live_layer_opened",
        name: `layer-${l}`,
        domain: "core",
        detail: `REAL vn-server LayerManager opened Layer L${l} (auth_space=${c.auth_space})`,
      });
    } else if (!splitAccounted.has(c.cell) && l === 0) {
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "live_cell_created",
        name: `cell-${c.cell}`,
        domain: "script",
        detail: `leased to node ${c.holder_node} (epoch ${c.lease_epoch})`,
      });
    }
  }

  for (const old of removed) {
    if (!removedAccounted.has(old.cell)) {
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "live_cell_removed",
        name: `cell-${old.cell}`,
        domain: "core",
        detail: `retired / merged from node ${old.holder_node} (L${old.layer ?? 0})`,
      });
    }
  }

  // Detect live Cell migrations (holder_node changed on an existing cell).
  for (const c of nextCells) {
    const old = prev.get(c.cell);
    if (old && old.holder_node !== c.holder_node) {
      migrations++;
      events.push({
        id: nextEventId(),
        at_ms: atMs,
        kind: "live_cell_migrated",
        name: `cell-${c.cell}`,
        domain: "script",
        detail: `holder node ${old.holder_node} -> ${c.holder_node} (epoch ${old.lease_epoch} -> ${c.lease_epoch})`,
      });
    }
  }

  return { events, splits, layersOpened, migrations };
}

/** Parses one 1 Hz row from `vn-bot cluster-stress` stdout. */
export function parseStressLine(line: string): StressSample | null {
  const m = line.match(
    /^\s*(\d+)s\s*\|\s*(\d+)\s*\|\s*\+(\d+)\s*-(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\(\s*(\d+)\s*L\)\s*\|\s*([0-9.]+)\s*\|\s*(.*)$/,
  );
  if (!m) return null;
  return {
    sec: Number(m[1]),
    online: Number(m[2]),
    connects: Number(m[3]),
    disconnects: Number(m[4]),
    handoffs: Number(m[5]),
    node_migrations: Number(m[6]),
    layers: Number(m[7]),
    cells: Number(m[8]),
    voice_checks: Number(m[9]),
    voice_leaks: Number(m[10]),
    step_ms: Number(m[11]),
    event: (m[12] ?? "").trim(),
  };
}

/** Renders Prometheus text exposition from the current dashboard snapshot. */
export function renderPrometheus(
  status: StatusReport | null,
  top: TopReport | null,
  latestStress: StressSample | null,
  liveTopology?: LiveTopologySummary | null,
): string {
  const lines: string[] = [];
  if (status) {
    lines.push("# HELP vn_world_tick Authoritative cluster tick.");
    lines.push("# TYPE vn_world_tick counter");
    lines.push(`vn_world_tick ${status.tick}`);
    lines.push("# HELP vn_world_sessions Live player sessions.");
    lines.push("# TYPE vn_world_sessions gauge");
    lines.push(`vn_world_sessions ${status.sessions}`);
    lines.push("# HELP vn_nodes_total Running child nodes.");
    lines.push("# TYPE vn_nodes_total gauge");
    lines.push(`vn_nodes_total ${status.children.length}`);
    const ready = status.children.filter((c) => c.state === "ready").length;
    lines.push(`vn_nodes_ready ${ready}`);
    for (const c of status.children) {
      const name = c.name.replace(/"/g, '\\"');
      const dom = c.domain.replace(/"/g, '\\"');
      lines.push(`vn_node_ready{name="${name}",domain="${dom}"} ${c.state === "ready" ? 1 : 0}`);
      lines.push(`vn_node_restarts_total{name="${name}",domain="${dom}"} ${c.restarts}`);
    }
  }
  if (top) {
    for (const r of top.rows) {
      const name = r.name.replace(/"/g, '\\"');
      const kind = r.kind.replace(/"/g, '\\"');
      lines.push(`vn_top_cpu_permille{kind="${kind}",name="${name}"} ${r.cpu_permille}`);
      lines.push(`vn_top_mem_bytes{kind="${kind}",name="${name}"} ${r.mem_bytes}`);
      if (typeof r.tick_p99_us === "number") {
        lines.push(`vn_top_tick_p99_us{kind="${kind}",name="${name}"} ${r.tick_p99_us}`);
      }
    }
  }
  if (liveTopology) {
    lines.push("# HELP vn_live_cells_active Live Cell leases reported by vn-server mgmt MapMirror.");
    lines.push("# TYPE vn_live_cells_active gauge");
    lines.push(`vn_live_cells_active ${liveTopology.active_cells}`);
    lines.push("# HELP vn_live_layers_open Distinct active layers reported by vn-server.");
    lines.push("# TYPE vn_live_layers_open gauge");
    lines.push(`vn_live_layers_open ${liveTopology.layers_open.length}`);
    lines.push("# HELP vn_live_cell_splits_total Live OpenRaft Cell splits observed via mgmt.sock.");
    lines.push("# TYPE vn_live_cell_splits_total counter");
    lines.push(`vn_live_cell_splits_total ${liveTopology.splits_detected}`);
  }
  if (latestStress) {
    lines.push(`vn_stress_online_players ${latestStress.online}`);
    lines.push(`vn_stress_cell_handoffs_per_sec ${latestStress.handoffs}`);
    lines.push(`vn_stress_node_migrations_per_sec ${latestStress.node_migrations}`);
    lines.push(`vn_stress_layers_open ${latestStress.layers}`);
    lines.push(`vn_stress_cells_active ${latestStress.cells}`);
    lines.push(`vn_stress_voice_leaks_total ${latestStress.voice_leaks}`);
  }
  return `${lines.join("\n")}\n`;
}

let reqSeq = 1;

/** Sends one JSON Lines RPC to `vn-mgmt` over the local 0600 Unix domain socket. */
function mgmtRpc<T>(socketPath: string, cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  return new Promise((resolvePromise, rejectPromise) => {
    const id = reqSeq++;
    const sock = createConnection(socketPath);
    let buf = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        sock.destroy();
        rejectPromise(new Error(`vn-mgmt timeout on ${cmd}`));
      }
    }, 1500);

    sock.on("error", (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        rejectPromise(err);
      }
    });
    sock.on("connect", () => {
      sock.write(`${JSON.stringify({ v: 1, id, cmd, args })}\n`);
    });
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl !== -1 && !settled) {
        settled = true;
        clearTimeout(timer);
        const line = buf.slice(0, nl);
        sock.end();
        try {
          const resp = JSON.parse(line) as { ok?: boolean; result?: T; error?: { message?: string } };
          if (resp.ok) resolvePromise(resp.result as T);
          else rejectPromise(new Error(resp.error?.message ?? `mgmt error on ${cmd}`));
        } catch (e) {
          rejectPromise(e);
        }
      }
    });
  });
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolvePromise) => {
    let raw = "";
    req.on("data", (c) => {
      if (raw.length < 16_384) raw += c.toString("utf8");
    });
    req.on("end", () => {
      try {
        resolvePromise(raw ? (JSON.parse(raw) as Record<string, unknown>) : {});
      } catch {
        resolvePromise({});
      }
    });
  });
}

export function startDashboardServer(opts: {
  dataDir: string;
  port: number;
  host?: string;
  intervalMs?: number;
  repoRoot?: string;
}) {
  const here = dirname(fileURLToPath(import.meta.url));
  const repoRoot = opts.repoRoot ?? resolve(here, "../../..");
  const dataDir = resolve(opts.dataDir);
  const socketPath = join(dataDir, "run", "mgmt", "mgmt.sock");
  const htmlPath = join(here, "public", "index.html");
  const indexHtml = readFileSync(htmlPath, "utf8");
  const host = opts.host ?? "127.0.0.1";
  const intervalMs = Math.max(250, opts.intervalMs ?? 500);

  let eventId = 1;
  const nextEventId = () => eventId++;

  let connected = false;
  let lastError: string | null = null;
  let status: StatusReport | null = null;
  let top: TopReport | null = null;
  let sessions: unknown[] = [];
  let leases: LeaseReport | null = null;
  let partitions: unknown = null;
  let prevTick: { tick: number; atMs: number } | null = null;
  const prevChildren = new Map<string, ChildStatus>();
  const prevLeases = new Map<number, CellLeaseInfo>();
  let liveSplitsDetected = 0;
  let liveLayersOpenedDetected = 0;
  let liveMigrationsDetected = 0;
  const childBornAt = new Map<string, number>();
  const history: HistoryPoint[] = [];
  const events: LifecycleEvent[] = [];

  // Optional in-dashboard 10k-45k stress & live UDP bot wave processes
  let stressProc: ChildProcess | null = null;
  let stressRunning = false;
  let stressTarget = 0;
  let stressSummary = "";
  let stressTelemetry: unknown = null;
  const stressHistory: StressSample[] = [];
  let botProc: ChildProcess | null = null;
  let botRunning = false;

  const sseClients = new Set<ServerResponse>();

  function pushEvent(ev: LifecycleEvent) {
    events.push(ev);
    if (events.length > 250) events.shift();
  }

  function currentLiveTopology(): LiveTopologySummary {
    const cells = leases?.cells ?? [];
    const layerSet = new Set<number>();
    const holderSet = new Set<number>();
    for (const c of cells) {
      layerSet.add(c.layer ?? 0);
      holderSet.add(c.holder_node);
    }
    return {
      active_cells: cells.length,
      layers_open: [...layerSet].sort((a, b) => a - b),
      holders: [...holderSet].sort((a, b) => a - b),
      splits_detected: liveSplitsDetected,
      layers_opened_detected: liveLayersOpenedDetected,
      migrations_detected: liveMigrationsDetected,
    };
  }

  function buildSnapshot() {
    const bornMap: Record<string, number> = {};
    for (const [k, v] of childBornAt.entries()) bornMap[k] = v;
    return {
      at_ms: Date.now(),
      connected,
      socket_path: socketPath,
      data_dir: dataDir,
      last_error: lastError,
      status,
      top,
      sessions,
      leases,
      live_topology: currentLiveTopology(),
      partitions,
      child_born_at: bornMap,
      history,
      events: events.slice(-100),
      stress: {
        running: stressRunning,
        target_players: stressTarget,
        summary: stressSummary,
        history: stressHistory.slice(-120),
        latest: stressHistory.length > 0 ? stressHistory[stressHistory.length - 1] : null,
        telemetry: stressTelemetry,
      },
      bots: {
        running: botRunning,
      },
    };
  }

  function broadcast(eventName: string, payload: unknown) {
    const msg = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of sseClients) {
      try {
        res.write(msg);
      } catch {
        sseClients.delete(res);
      }
    }
  }

  async function pollOnce() {
    const now = Date.now();
    try {
      const s = await mgmtRpc<StatusReport>(socketPath, "status");
      const pids = s.children.map((c) => c.pid).filter((p): p is number => typeof p === "number" && p > 0);
      const [tRaw, sess, ls, parts, osProcs] = await Promise.all([
        mgmtRpc<TopReport>(socketPath, "top", { limit: 200 }).catch(() => null),
        mgmtRpc<unknown[]>(socketPath, "sessions", { limit: 200 }).catch(() => []),
        mgmtRpc<LeaseReport>(socketPath, "leases", {}).catch(() => null),
        mgmtRpc<unknown>(socketPath, "partitions", {}).catch(() => null),
        sampleOsProcesses(pids),
      ]);

      // Build unified top rows merging real OS CPU/RSS per child PID with any `vn admin top` rows.
      const mergedRows: TopRow[] = [];
      const seenChild = new Set<string>();
      if (tRaw && Array.isArray(tRaw.rows)) {
        for (const r of tRaw.rows) {
          const child = s.children.find((c) => c.name === r.name);
          const proc = child?.pid ? osProcs.get(child.pid) : undefined;
          if (child) seenChild.add(child.name);
          mergedRows.push({
            ...r,
            cpu_permille: r.cpu_permille > 0 ? r.cpu_permille : (proc?.cpu_permille ?? 0),
            mem_bytes: r.mem_bytes > 0 ? r.mem_bytes : (proc?.mem_bytes ?? 0),
          });
        }
      }
      for (const c of s.children) {
        if (seenChild.has(c.name)) continue;
        const proc = c.pid ? osProcs.get(c.pid) : undefined;
        mergedRows.push({
          kind: "child",
          name: c.name,
          cpu_permille: proc?.cpu_permille ?? 0,
          mem_bytes: proc?.mem_bytes ?? 0,
          tick_p50_us: null,
          tick_p99_us: null,
          sessions: c.name === "edge" ? s.sessions : null,
        });
      }
      const t: TopReport = { rows: mergedRows };

      if (!connected) {
        connected = true;
        lastError = null;
        pushEvent({
          id: nextEventId(),
          at_ms: now,
          kind: "server_connected",
          name: s.world,
          detail: `connected to vn-server (${s.profile}, ${s.children.length} children)`,
        });
      }

      const diffs = diffChildren(prevChildren, s.children, now, nextEventId);
      for (const d of diffs) {
        if (d.kind === "node_created") childBornAt.set(d.name, now);
        if (d.kind === "node_removed") childBornAt.delete(d.name);
        pushEvent(d);
      }
      prevChildren.clear();
      for (const c of s.children) {
        prevChildren.set(c.name, c);
        if (!childBornAt.has(c.name)) childBornAt.set(c.name, now);
      }

      let tickHz = 0;
      if (prevTick && now > prevTick.atMs && s.tick >= prevTick.tick) {
        tickHz = ((s.tick - prevTick.tick) * 1000) / (now - prevTick.atMs);
      }
      prevTick = { tick: s.tick, atMs: now };

      let cpuTotalPermille = 0;
      let memTotalBytes = 0;
      for (const c of s.children) {
        const proc = c.pid ? osProcs.get(c.pid) : undefined;
        if (proc) {
          cpuTotalPermille += proc.cpu_permille;
          memTotalBytes += proc.mem_bytes;
        }
      }

      status = s;
      top = t;
      sessions = sess;
      if (ls && Array.isArray(ls.cells)) {
        const leaseDiff = diffLeases(prevLeases, ls.cells, now, nextEventId);
        liveSplitsDetected += leaseDiff.splits;
        liveLayersOpenedDetected += leaseDiff.layersOpened;
        liveMigrationsDetected += leaseDiff.migrations;
        for (const ev of leaseDiff.events) pushEvent(ev);
        prevLeases.clear();
        for (const c of ls.cells) prevLeases.set(c.cell, c);
      }
      leases = ls;
      partitions = parts;

      history.push({
        at_ms: now,
        sessions: s.sessions,
        tick: s.tick,
        tick_hz: Number(tickHz.toFixed(1)),
        nodes_total: s.children.length,
        nodes_ready: s.children.filter((c) => c.state === "ready").length,
        cpu_total_pct: Number((cpuTotalPermille / 10).toFixed(1)),
        mem_total_mb: Number((memTotalBytes / (1024 * 1024)).toFixed(1)),
      });
      if (history.length > 120) history.shift();
    } catch (err) {
      if (connected) {
        connected = false;
        pushEvent({
          id: nextEventId(),
          at_ms: now,
          kind: "server_disconnected",
          name: status?.world ?? "world",
          detail: `lost connection to ${socketPath}`,
        });
      }
      lastError = err instanceof Error ? err.message : String(err);
    }
    broadcast("snapshot", buildSnapshot());
  }

  function findBin(name: string): string {
    const debugBin = join(repoRoot, "target", "debug", name);
    if (existsSync(debugBin)) return debugBin;
    const releaseBin = join(repoRoot, "target", "release", name);
    if (existsSync(releaseBin)) return releaseBin;
    return debugBin;
  }

  function startStress(players: number, durationS: number, nodes: number) {
    if (stressProc) {
      stressProc.kill("SIGTERM");
      stressProc = null;
    }
    const bin = findBin("vn-bot");
    if (!existsSync(bin)) {
      throw new Error(`vn-bot binary not found at ${bin} (run cargo build -p vn-bot)`);
    }
    stressHistory.length = 0;
    stressSummary = "";
    stressTelemetry = null;
    stressRunning = true;
    stressTarget = players;
    pushEvent({
      id: nextEventId(),
      at_ms: Date.now(),
      kind: "stress_event",
      name: "cluster-stress",
      detail: `started ${players.toLocaleString()} players / ${durationS}s / ${nodes} nodes`,
    });
    const child = spawn(
      bin,
      [
        "cluster-stress",
        "--players",
        String(players),
        "--duration",
        `${durationS}s`,
        "--nodes",
        String(nodes),
        "--telemetry",
      ],
      { cwd: repoRoot },
    );
    stressProc = child;
    let carry = "";
    child.stdout.on("data", (chunk: Buffer) => {
      carry += chunk.toString("utf8");
      const lines = carry.split("\n");
      carry = lines.pop() ?? "";
      for (const line of lines) {
        if (line.startsWith("TELEM ")) {
          try {
            stressTelemetry = JSON.parse(line.slice(6));
            broadcast("snapshot", buildSnapshot());
          } catch {
            // ignore malformed frame
          }
          continue;
        }
        const parsed = parseStressLine(line);
        if (parsed) {
          stressHistory.push(parsed);
          if (parsed.event && parsed.event !== "steady") {
            pushEvent({
              id: nextEventId(),
              at_ms: Date.now(),
              kind: "stress_event",
              name: `t=${parsed.sec}s`,
              detail: `${parsed.event} (online=${parsed.online.toLocaleString()}, handoffs=${parsed.handoffs}, mig=${parsed.node_migrations})`,
            });
          }
          broadcast("snapshot", buildSnapshot());
        } else if (line.trim().startsWith("RESULT:")) {
          stressSummary = line.trim();
          pushEvent({
            id: nextEventId(),
            at_ms: Date.now(),
            kind: "stress_event",
            name: "cluster-stress",
            detail: stressSummary,
          });
          broadcast("snapshot", buildSnapshot());
        }
      }
    });
    child.on("close", () => {
      stressRunning = false;
      stressProc = null;
      broadcast("snapshot", buildSnapshot());
    });
  }

  function startLiveBots(bots: number, durationS: number, scenario: string) {
    if (botProc) {
      botProc.kill("SIGTERM");
      botProc = null;
    }
    const bin = findBin("vn-bot");
    const tokenKey = join(dataDir, "run", "dev", "token.key");
    const worldToml = join(dataDir, "world.toml");
    if (!existsSync(bin) || !existsSync(tokenKey) || !existsSync(worldToml)) {
      throw new Error("vn-server must be running with --profile dev (token.key & world.toml required)");
    }
    const tomlText = readFileSync(worldToml, "utf8");
    const match = tomlText.match(/^id\s*=\s*"([0-9a-fA-F]+)"/m);
    if (!match?.[1]) throw new Error("cannot parse world id from world.toml");
    const worldIdDec = BigInt(`0x${match[1]}`).toString(10);

    botRunning = true;
    const seed = Math.floor(Date.now() / 1000) % 10000;
    pushEvent({
      id: nextEventId(),
      at_ms: Date.now(),
      kind: "bots_wave",
      name: "vn-bot",
      detail: `launching ${bots} real UDP/AEAD bots (${scenario}, ${durationS}s) against 127.0.0.1:47000`,
    });
    const child = spawn(
      bin,
      [
        "run",
        "--transport",
        "vn-net",
        "--server",
        "127.0.0.1:47000",
        "--token-key-file",
        tokenKey,
        "--world-id",
        worldIdDec,
        "--seed",
        String(seed),
        "-n",
        String(bots),
        "-s",
        scenario,
        "-d",
        `${durationS}s`,
      ],
      { cwd: repoRoot },
    );
    botProc = child;
    child.on("close", (code) => {
      botRunning = false;
      botProc = null;
      pushEvent({
        id: nextEventId(),
        at_ms: Date.now(),
        kind: "bots_wave",
        name: "vn-bot",
        detail: `real UDP bot wave finished (exit=${code ?? 0})`,
      });
      broadcast("snapshot", buildSnapshot());
    });
  }

  const timer = setInterval(() => {
    void pollOnce();
  }, intervalMs);
  void pollOnce();

  const server = createServer(async (req, res) => {
    const url = req.url ?? "/";
    if (req.method === "GET" && (url === "/" || url === "/index.html")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(indexHtml);
      return;
    }
    if (req.method === "GET" && url === "/api/snapshot") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(buildSnapshot()));
      return;
    }
    if (req.method === "GET" && url === "/metrics") {
      const latest = stressHistory.length > 0 ? stressHistory[stressHistory.length - 1] : null;
      res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
      res.end(renderPrometheus(status, top, latest, currentLiveTopology()));
      return;
    }
    if (req.method === "GET" && url === "/api/stream") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      sseClients.add(res);
      res.write(`event: snapshot\ndata: ${JSON.stringify(buildSnapshot())}\n\n`);
      req.on("close", () => sseClients.delete(res));
      return;
    }
    if (req.method === "POST" && url === "/api/stress/start") {
      const body = await readJsonBody(req);
      const players = Math.min(50_000, Math.max(100, Number(body.players ?? 25_000)));
      const duration = Math.min(300, Math.max(5, Number(body.duration ?? 60)));
      const nodes = Math.min(32, Math.max(2, Number(body.nodes ?? 8)));
      try {
        startStress(players, duration, nodes);
        // Also kick a real encrypted UDP/AEAD bot wave against the live vn-server if connected so real
        // child processes (`edge`, `sim-0..sim-7`) show live sessions + CPU simultaneously!
        if (connected && !botRunning) {
          try {
            startLiveBots(40, Math.min(duration, 30), "mixed");
          } catch {
            // Non-fatal if dev token key isn't present.
          }
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      } catch (e) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: e instanceof Error ? e.message : String(e) }));
      }
      return;
    }
    if (req.method === "POST" && url === "/api/stress/stop") {
      if (stressProc) {
        stressProc.kill("SIGTERM");
        stressProc = null;
      }
      stressRunning = false;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.method === "POST" && url === "/api/bots/start") {
      const body = await readJsonBody(req);
      const bots = Math.min(500, Math.max(1, Number(body.bots ?? 40)));
      const duration = Math.min(120, Math.max(5, Number(body.duration ?? 20)));
      const scenario = String(body.scenario ?? "mixed").replace(/[^a-z]/g, "") || "mixed";
      try {
        startLiveBots(bots, duration, scenario);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      } catch (e) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: e instanceof Error ? e.message : String(e) }));
      }
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });

  server.listen(opts.port, host);
  return {
    server,
    close() {
      clearInterval(timer);
      if (stressProc) stressProc.kill("SIGTERM");
      if (botProc) botProc.kill("SIGTERM");
      for (const res of sseClients) res.end();
      server.close();
    },
  };
}

// CLI entrypoint when invoked directly: `node sdk/mgmt/dashboard/server.ts --data-dir ./tmp-live-world --port 8787`
const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  let dataDir = "./tmp-live-world";
  let port = 8787;
  let intervalMs = 500;
  for (let i = 2; i < process.argv.length; i++) {
    const arg = process.argv[i];
    if (arg === "--data-dir" && process.argv[i + 1]) dataDir = process.argv[++i]!;
    else if (arg === "--port" && process.argv[i + 1]) port = Number(process.argv[++i]);
    else if (arg === "--interval-ms" && process.argv[i + 1]) intervalMs = Number(process.argv[++i]);
  }
  const handle = startDashboardServer({ dataDir, port, intervalMs });
  console.log(`ViNetwork Live Metrics Dashboard listening on http://127.0.0.1:${port}`);
  console.log(`Watching vn-server management socket at ${resolve(dataDir, "run", "mgmt", "mgmt.sock")}`);
  console.log(`Prometheus metrics endpoint: http://127.0.0.1:${port}/metrics`);
  process.on("SIGINT", () => {
    handle.close();
    process.exit(0);
  });
}
