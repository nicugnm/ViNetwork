// SPDX-License-Identifier: MIT OR Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import {
  diffChildren,
  parseStressLine,
  renderPrometheus,
  sampleOsProcesses,
  startDashboardServer,
  type ChildStatus,
} from "../server.ts";

test("sampleOsProcesses reads real OS RSS memory and CPU for current process", async () => {
  const map = await sampleOsProcesses([process.pid]);
  const self = map.get(process.pid);
  assert.ok(self, "expected current PID in ps output");
  assert.ok(self.mem_bytes > 0, `expected RSS > 0, got ${self.mem_bytes}`);
  assert.ok(self.cpu_permille >= 0);
});

test("diffChildren detects node creation, readiness transition, restart, and removal", () => {
  let id = 1;
  const nextId = () => id++;
  const prev = new Map<string, ChildStatus>();

  const c1: ChildStatus = {
    name: "sim-0",
    roles: ["cell-worker"],
    domain: "script",
    pid: 100,
    state: "starting",
    restarts: 0,
  };
  const ev1 = diffChildren(prev, [c1], 1000, nextId);
  assert.equal(ev1.length, 1);
  assert.equal(ev1[0]?.kind, "node_created");
  assert.equal(ev1[0]?.name, "sim-0");

  prev.set("sim-0", c1);
  const c2: ChildStatus = { ...c1, state: "ready", pid: 200, restarts: 1 };
  const ev2 = diffChildren(prev, [c2], 2000, nextId);
  assert.deepEqual(
    ev2.map((e) => e.kind),
    ["node_restarted", "node_state_changed"],
  );

  prev.set("sim-0", c2);
  const ev3 = diffChildren(prev, [], 3000, nextId);
  assert.equal(ev3.length, 1);
  assert.equal(ev3[0]?.kind, "node_removed");
});

test("parseStressLine extracts live cluster-stress metrics cleanly", () => {
  const sample = parseStressLine(
    "  8s |   25000 | +3562  -437   |    11654 |     5824 |      7 |    20 |    24 ( 0 L) |   18.27 | OPEN_L2(g3) SPLIT(c1)",
  );
  assert.ok(sample);
  assert.equal(sample.sec, 8);
  assert.equal(sample.online, 25000);
  assert.equal(sample.handoffs, 11654);
  assert.equal(sample.node_migrations, 5824);
  assert.equal(sample.layers, 7);
  assert.equal(sample.cells, 20);
  assert.equal(sample.voice_leaks, 0);
  assert.equal(sample.event, "OPEN_L2(g3) SPLIT(c1)");
});

test("renderPrometheus and HTTP endpoints serve HTML, snapshot JSON, and Prometheus text", async () => {
  const prom = renderPrometheus(
    {
      world: "abc",
      profile: "dev",
      version: "0.0.0",
      mode: "cluster-of-one",
      public: false,
      uptime_s: 12,
      tick: 360,
      sessions: 40,
      capacity: 10000,
      reservations: 0,
      waitlist: 0,
      children: [
        { name: "services", roles: ["services"], domain: "script", pid: 99, state: "ready", restarts: 0 },
      ],
    },
    null,
    null,
  );
  assert.ok(prom.includes("vn_world_sessions 40"));
  assert.ok(prom.includes('vn_node_ready{name="services",domain="script"} 1'));

  const port = 18787 + Math.floor(Math.random() * 1000);
  const handle = startDashboardServer({ dataDir: "/tmp/nonexistent-vn-dash-test", port, intervalMs: 2000 });
  try {
    const htmlResp = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(htmlResp.status, 200);
    assert.ok((await htmlResp.text()).includes("ViNetwork Live Cluster"));

    const snapResp = await fetch(`http://127.0.0.1:${port}/api/snapshot`);
    assert.equal(snapResp.status, 200);
    const snap = (await snapResp.json()) as { connected: boolean };
    assert.equal(snap.connected, false);
  } finally {
    handle.close();
  }
});
