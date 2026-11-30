<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# plugin-rust: a native ViNetwork plugin in Rust

A non-normative example (D11): `acme-garage`, the owner's vehicle storage behind three domain methods of
`acme:garage/garage` (`wit/acme-garage.wit`), over a mock database driver. No SQL, query strings or connection
handles cross the interface; a resource granted `plugin:acme-garage/garage` can park, list and take vehicles of the
acting player, nothing else.

| Path | What |
|---|---|
| `wit/acme-garage.wit` | the plugin's WIT package (`@vn plugin-service` interfaces) |
| `build.rs` | generates the bindings (types, the `Garage` trait, the dispatcher) from `wit/` with the vn-idl plugin generator |
| `src/lib.rs` | the plugin: `Driver` (your database), `Garage` (domain rules), `export_plugin!` |
| `fuzz/` | generated cargo-fuzz targets, one per entry point (`cargo +nightly fuzz run garage__park`) |

The bindings follow the WIT on every build. Regenerate the fuzz targets after editing the WIT (from the repository
root):

```sh
vn-idl plugin --deps sdk/api sdk/templates/plugin-rust/wit --out /tmp/gen
mkdir -p sdk/templates/plugin-rust/fuzz && cp -r /tmp/gen/fuzz/acme-garage/rust/. sdk/templates/plugin-rust/fuzz/
```

Build and test: `cargo build -p acme-garage-plugin` gives `libacme_garage_plugin.so`; `cargo test -p acme-garage-plugin`
calls the exported table the way the plugin host does.

Deploying: list the library in world config with its SHA-256 and the manifest (`provides =
["acme:garage/garage"]`, plus any host interfaces, egress, `net.direct`, data and secrets it needs). The host runs it
in a plugin-host worker child by default; `isolation = "in-process"` is an explicit, full-trust opt-in refused for
plugins that declare secrets, egress or `net.direct`.
