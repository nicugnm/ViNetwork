# `example-metrics-telemetry` (Non-Normative Example)

A lightweight, clean-room ViNetwork resource plugin (Luau) that hooks `player.joined` and `player.left` on every cell worker (`sim-*`), keeps per-ped session markers across Cell handoffs, and emits structured `metrics.telemetry` lines.

Pair it with the live observability dashboard in [`../../mgmt/dashboard/`](../../mgmt/dashboard/) to visualize running nodes, node creation/restarts, CPU/RAM/tick per child & resource (`vn admin top`), Cell leases, sessions, and live 10k–45k cluster stress metrics.

## Build & Verify

```bash
vn check sdk/examples/metrics-telemetry
vn build sdk/examples/metrics-telemetry
```
