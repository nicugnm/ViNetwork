<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# freeroam-ts: the freeroam gamemode in TypeScript (non-normative)

The TypeScript twin of [`../freeroam-luau`](../freeroam-luau/): the same schema (as package
`example:freeroam-ts`), the same events, components, state record, config knobs and commands. `vn-tsc` compiles it
to Luau; `vn check` type-checks it against typings generated for exactly the capabilities the manifest requests.

| Path | What |
|---|---|
| `vn-resource.toml` | manifest and config knobs |
| `schema.wit` | net events, components and the `status` state record |
| `src/sim/main.ts` | the server side |
| `src/client/main.ts` | the client side: `/say`, `/car`, `/respawn`, chat and tip output |
| `src/shared/content.ts` | tips, the vehicle list, nameplate labels, `errorKind` for host errors |

See the Luau README for what the gamemode shows.

## The one difference

The respawn delay. The Luau variant arms an **entity timer**, which migrates with the ped when it changes cell
during the delay. An entity timer takes a `Buffer` payload, and TypeScript cannot create a `Buffer` yet (there is no
byte or text codec in the generated API). This variant therefore uses a VM timer (`timers.after`) and re-checks
`entities.isAuthority(ped)` when it fires: a ped that changed cell during the delay is not moved, and the player can
ask again after the cooldown.

## Build

```sh
vn check sdk/examples/freeroam-ts          # needs the pinned vn-tsc (node tools/vn-tsc/scripts/build.mjs)
vn build sdk/examples/freeroam-ts --out /tmp/freeroam-ts
vn verify sdk/examples/freeroam-ts --bundle /tmp/freeroam-ts
```

## Dialect notes

- String `length` counts bytes, as in Luau (ADR-0004 X3); the chat limit is in bytes on both sides.
- Conditions must be booleans (VNTS2001): `if (x !== undefined)`, never `if (x)`.
- Host errors are thrown as values with an `error` field (an enum string or a `{ tag, val }` variant);
  `errorKind` in `src/shared/content.ts` reads it without `instanceof`.
