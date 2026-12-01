<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Time

Scripts see two clocks: world time (`vn.time.now()`, `vn.time.tick()`) and the UTC wall clock (`vn.time.wall()`).
The text below is the normative SDK wording from ADR-0004 revision 4.2 (SR9, rewritten for ADR-0012 D12); the same
text is in the `vn:runtime/time` doc comments in `sdk/api/runtime.wit` and therefore in the generated `.d.ts`,
`.d.luau` and reference pages (`sdk/types/docs/vn/runtime/time.md`).

## World time

`vn.time.now()` returns **world time** in milliseconds: the current tick × 1000 / 30. On the server every script
that runs in the same tick sees the same value; on clients it is the session's estimate and is not authoritative.
World time never runs backwards and advances at about real speed, but it is **not a clock**: it does not advance
while the world is down, and a whole-world restart moves it forward by about 30-60 seconds (more after restoring a
backup). Do not turn it into a date, do not compare it with `vn.time.wall()`, and do not use it (or the tick) as a
unique id; use `vn.callId()` or `vn.durableKey(...)`.

## Timers across restarts

Entity timers (`timers.arm`) and lease cooldowns count world time. If the world restarts while one is pending, it
keeps its remaining world time, so it fires later in real time by however long the world was down; timers that
were due during the skipped seconds fire as soon as the world is back. `timers.after`, `timers.every` and
`vn.sleep` belong to the running script and are gone after any restart, reload or move.

## Wall clock

`vn.time.wall()` returns the UTC wall clock in milliseconds. Use it for anything that must hold in real time across
restarts (a ban that ends at a given hour, a daily reward) and for every timestamp you store in KV, send over HTTP or
write to your database. The wall clock can step when the host's clock is corrected, so do not use it to measure
short intervals; use `vn.time.now()` for that.

## Examples (non-normative)

TypeScript:

```ts
import { time } from "@vn/sim";

// A cooldown inside one running world: world time.
const readyAt = time.now() + 5_000;
const ready = () => time.now() >= readyAt;

// A ban that must end at a real hour, even across restarts: the wall clock, stored with the record.
const banUntilUtcMs = time.wall() + 24 * 60 * 60 * 1000;
```

Luau:

```luau
local vn = require("@vn/sim")

local readyAt = vn.time.now() + 5000
local banUntilUtcMs = vn.time.wall() + 24 * 60 * 60 * 1000
```

## References

- ADR-0004 revision 4.2 (SR9 rewritten), ADR-0012 D12 (`tick ≠ (wall − t0) × 30`), contracts §5.9.
- Receipts and credentials use the wall clock with explicit skew (ADR-0012 contract delta 9); see
  `sdk/receipt/README.md` for owner backends.
