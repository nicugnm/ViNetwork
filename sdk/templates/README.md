<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# sdk/templates: starting points for `vn new`

`vn new <template> <namespace>-<name>` copies one of these directories and fills in the placeholders. The
templates are compiled into the `vn` binary (`tools/vn-cli/build.rs`); `vn new --templates <dir>` reads a template
tree from disk instead.

| Template | Sim side | Client side |
|---|---|---|
| `luau-basic` | Luau | Luau |
| `ts-basic` | TypeScript | TypeScript |
| `mixed` | Luau | TypeScript |

Placeholders (`tools/vn-cli/src/template.rs`): `{{name}}` the resource name (`acme-hello`), `{{ns}}` and `{{pkg}}`
its WIT package (`acme:hello`), `{{publisher}}` (`--publisher`, default the namespace) and `{{api}}` the SDK's API
version. Every template must pass `vn new` → `vn build` → `vn check` → `vn verify`
(`cargo test -p vn-cli --test roundtrip`).
