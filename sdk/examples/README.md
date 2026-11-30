<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# sdk/examples: non-normative example resources

ViNetwork is a framework, not a game server (D11): gamemodes, economies and databases are the server owner's.
These examples show one way to build them on the framework's primitives. Nothing here is part of the API, and the
framework does not depend on any of it. Copy what helps.

| Example | Language | Shows |
|---|---|---|
| [`freeroam-luau`](freeroam-luau/) | Luau | player spawn handling, chat over typed net events, vehicles on request, respawn with an entity timer, a replicated component, world-wide replicated state with compare-and-set, config knobs, client commands |
| [`freeroam-ts`](freeroam-ts/) | TypeScript | the same gamemode in TypeScript (one documented difference) |
| [`economy-safely`](economy-safely/) | TypeScript | money kept in the owner's own HTTP service: attested events with receipts, idempotency keys, a fenced lease; no framework database |

Every example builds and verifies with the CLI (`cargo test -p vn-cli --test roundtrip` does this for all of them):

```sh
vn check sdk/examples/freeroam-luau
vn build sdk/examples/freeroam-luau --out /tmp/freeroam-dist
vn verify sdk/examples/freeroam-luau --bundle /tmp/freeroam-dist
```

**Status (2026-11-30):** the examples type-check (TypeScript) or compile (Luau) against the generated SDK, build
into bundles and verify byte for byte. They do not run in a world yet: the sim and client executors of `vn-server`
and `vn-client-core` do not load scripts yet, and the runtime's Luau binding is being moved to the generated one.
Spawn points, vehicle model names, area-set names and the economy service's host are invented placeholders; none
of them is a game fact.
