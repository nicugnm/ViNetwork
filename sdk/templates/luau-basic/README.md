<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# {{name}}

A ViNetwork resource in Luau, created by `vn new luau-basic {{name}}`.

| Path | What |
|---|---|
| `vn-resource.toml` | the manifest: name, version, API version, sides, capabilities |
| `schema.wit` | the resource's own net events (`@gen/{{name}}`); every client event is validated against it |
| `src/sim/main.luau` | the server side, on the cell workers that host the players' entities |
| `src/client/main.luau` | the client side |
| `src/shared/greeting.luau` | pure code required by both sides (`require("../shared/greeting")`) |

## Commands

```sh
vn check            # manifest, capabilities, API version, schema lint, Luau compile check
vn build            # writes dist/: the bundle, its record (bundle.json) and, with an operator key, its signature
vn verify           # rebuilds from source and requires dist/ byte for byte
```

`vn build --key <operator key>` (or `$VN_OPERATOR_KEY_FILE`) signs the bundle. The key is an Ed25519 PKCS#8 PEM
file with mode 0600, for example from `openssl genpkey -algorithm ed25519 -out operator.pem`.

## Notes

- The licence header in each file is the SDK's; replace it with your own.
- Luau files are checked by the pinned Luau compiler in `vn build` (syntax, the 200-locals limit). Types are not
  checked yet; `luau-lsp` with the SDK's `sdk/types/luau/*.d.luau` gives editor checks.
- A file under a path segment named after another side (`sim`, `client`, `service`) is left out of this side.
