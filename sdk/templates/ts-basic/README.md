<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# {{name}}

A ViNetwork resource in TypeScript, created by `vn new ts-basic {{name}}`. TypeScript is compiled to Luau by
`vn-tsc` (D8): the same VM family runs it on servers and clients. Node 22 is needed on the build machine only.

| Path | What |
|---|---|
| `vn-resource.toml` | the manifest: name, version, API version, sides, capabilities |
| `schema.wit` | the resource's own net events (`@gen/{{name}}`); every client event is validated against it |
| `src/sim/main.ts` | the server side, on the cell workers that host the players' entities |
| `src/client/main.ts` | the client side |
| `src/shared/greeting.ts` | pure code imported by both sides |

## Commands

```sh
vn check            # manifest, capabilities, API version, schema lint, TypeScript types and the vn-ts-portable lint
vn build            # vn-tsc per side, the Luau check of every chunk, dist/ with the toolchain digests
vn verify           # rebuilds from source with the pinned toolchain and requires dist/ byte for byte
```

`vn build` and `vn verify` need the pinned vn-tsc: run `node tools/vn-tsc/scripts/build.mjs` in the SDK checkout
(it installs into `$VN_TSC_HOME`, default `~/.cache/vinetwork/vn-tsc`). A toolchain whose digests differ from the
SDK's `tools/vn-tsc/digests.lock.json` is refused.

## Notes

- The typings are generated per resource with only the capabilities it requests: calling an API you did not
  request (for example `http` without `request = ["http"]`) fails to type-check, as it would be absent at run time.
- The TypeScript dialect is documented in `tools/vn-tsc/README.md` (no `Date`, `JSON`, `console`, regular
  expressions or `BigInt`; conditions must be booleans; string `length` counts bytes, as in Luau).
- The licence header in each file is the SDK's; replace it with your own.
