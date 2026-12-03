<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# freeroam-luau: a freeroam gamemode in Luau (non-normative)

A small freeroam gamemode: players arrive, chat with the players near them, ask for vehicles and respawn at their
arrival point, while a world-wide tip line rotates. [`../freeroam-ts`](../freeroam-ts/) is the same gamemode in
TypeScript.

| Path | What |
|---|---|
| `vn-resource.toml` | manifest and four config knobs (chat radius, respawn delay and cooldown, tip interval) |
| `schema.wit` | net events `chat-say`, `chat-line`, `vehicle-request`, `respawn-request`; components `nameplate`, `rider`; state `status` |
| `src/sim/main.luau` | the server side |
| `src/client/main.luau` | the client side: `/say`, `/car`, `/respawn`, chat and tip output |
| `src/shared/content.luau` | tips, the vehicle list, nameplate labels |

## What it shows

- **Spawn:** the framework places the player's ped; on `player.joined` the executor that hosts the ped sets a
  `nameplate` (replicated to nearby clients) and a `rider` component that remembers the arrival point.
- **Send after placement:** the gateway drops a client event that arrives before the sender's ped exists
  (at-most-once). The client therefore holds the event of a command typed before `vn.entities.localPed()` returns a
  ped. Once the ped exists, held events go out in order, 1 s apart (the schema's 1/s rates); at most 8 are held.
- **Chat:** `chat-say` is validated by its schema (≤140 bytes, ≤1/s with a burst of 3) before the handler runs; the
  handler trims it, drops control characters and relays it with `net.emitNear`, so a line reaches only players who
  can see the speaker. There is no broadcast to every player by design.
- **Vehicles:** the client sends an index, the server picks the model from its own list (models are opaque adapter
  names, [INVENTED]); one vehicle per player, the previous one is despawned.
- **Timers:** the respawn uses an entity timer (`timers.arm` / `timers.onFired`), which migrates with the ped if it
  changes cell during the delay; the tip line uses `timers.every`; the cooldown is kept on the ped.
- **Replicated state:** `status` is a world-scope record with `view=true`. Every sim executor runs the tip timer, and
  a compare-and-set on the record version lets one of them advance the tip. Clients subscribe to the record, so a
  world-wide message costs one record write, not a send per player.
- **Per-entity state in components:** an executor's tables stay behind when a ped moves to another cell; components
  move with it.

## Build

```sh
vn check sdk/examples/freeroam-luau
vn build sdk/examples/freeroam-luau --out /tmp/freeroam-luau
vn verify sdk/examples/freeroam-luau --bundle /tmp/freeroam-luau
```

## Limits

- Vehicles spawn at the ped's own position: the TypeScript twin cannot build a `Vec3` yet, and both variants avoid
  vector maths to stay identical. How the Game Adapter resolves a spawn on an occupied spot is [UNKNOWN]; a real
  gamemode picks a free spot nearby.
- A vehicle hosted by another executor when its player leaves stays until a sweep; a real gamemode tags vehicles
  with a component and sweeps them.
- Not runnable in a world yet (see `../README.md`).
