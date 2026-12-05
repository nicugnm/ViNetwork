# ViNetwork Live Metrics & Node Visualizer Dashboard (Non-Normative Example)

Per **D11** and **ADR-0007 §Scope**, ViNetwork ships the management API, metrics primitives, and this non-normative example frontend — zero external npm dependencies required (runs directly with Node's native TypeScript runner).

## What It Visualizes Live

- **All Running Nodes & Node Creation:** Live cards for `ca`, `cm`, `store`, `auth`, `mgmt`, `edge`, `services`, and `sim-0..sim-N` color-coded by trust domain (`core` / `edge` / `script`), highlighting newly spawned nodes (`NEW`), live PIDs, states, restart counts, CPU bars, and RAM usage.
- **Real-Time Lifecycle Event Feed:** Exact timestamps for `NODE_CREATED`, `NODE_STATE_CHANGED`, `NODE_RESTARTED`, `NODE_REMOVED`, `HOTSPOT_SURGE`, `OPEN_L*`, `SPLIT(c*)`, `NODE_FAIL`, `NODE_REJOIN`.
- **Resources, Cells & Children (`vn admin top`):** Filterable live table with CPU %, Memory MB, and tick p50/p99 µs.
- **Prometheus Endpoint:** Scrape `http://127.0.0.1:8787/metrics` directly from Prometheus/Grafana.
- **Built-In One-Click Controls:** Launch 40 real encrypted UDP/AEAD `vn-bot` sessions against your live `vn-server` OR start a live 10k / 25k / 45k 60-second `cluster-stress` run right from the browser UI.

## Quickstart

```bash
# Terminal 1: start the dashboard FIRST so you watch every node get created live!
node sdk/mgmt/dashboard/server.ts --data-dir ./tmp-live-world --port 8787

# Open in browser: http://127.0.0.1:8787

# Terminal 2: initialize & start ALL vn-server nodes
./target/debug/vn --data-dir ./tmp-live-world world init --profile dev
VN_LOG=info ./target/debug/vn-server run --profile dev --data-dir ./tmp-live-world --children
```
