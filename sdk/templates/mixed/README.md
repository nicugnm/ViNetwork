<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# {{name}}

A ViNetwork resource with its sim side in Luau and its client side in TypeScript, created by
`vn new mixed {{name}}`. Each side picks its language by the extension of its `entry`; both sides share the schema
in `schema.wit` (`@gen/{{name}}` in either language).

| Path | What |
|---|---|
| `vn-resource.toml` | the manifest: name, version, API version, sides, capabilities |
| `schema.wit` | the resource's own net events; every client event is validated against it |
| `src/sim/main.luau` | the server side (Luau), on the cell workers that host the players' entities |
| `src/client/main.ts` | the client side (TypeScript, compiled to Luau by `vn-tsc`) |

## Commands

```sh
vn check            # manifest, capabilities, API version, schema lint, TypeScript types, Luau compile check
vn build            # vn-tsc for the client, the Luau check of every chunk, dist/ with the toolchain digests
vn verify           # rebuilds from source and requires dist/ byte for byte
```

TypeScript needs the pinned vn-tsc on the build machine (`node tools/vn-tsc/scripts/build.mjs` in the SDK).

## Notes

- Code shared between a Luau side and a TypeScript side has to be written twice (or kept in the schema): vn-tsc
  compiles TypeScript imports only, and a Luau side cannot import TypeScript.
- The licence header in each file is the SDK's; replace it with your own.
