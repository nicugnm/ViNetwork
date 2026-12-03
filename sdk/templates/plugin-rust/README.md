<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# plugin-rust: a native ViNetwork plugin in Rust

A non-normative example (D11): `acme-garage`, the owner's vehicle storage behind three domain methods of
`acme:garage/garage` (`wit/acme-garage.wit`: `park`, `vehicles`, `take`), over a mock database driver. No SQL, query
strings or connection handles cross the interface; a resource granted `plugin:acme-garage/garage` can park, list and
take vehicles of the acting player, nothing else. Idempotency keys are scoped per (player, method, key), so a retry is
answered once and one caller's key never replays another player's answer.

**Acting player (contracts revision 4.4 P6 "Evidence", P8).** `park` and `take` change state, so they act only for
`ctx.attested`: the player of a receipt the plugin host spent for the call. Add `@vn receipt=<your attest event>` (and
`receipt-bind`/`unbound` for their arguments) to `park` and `take` in your WIT, naming the `@vn attest
audience=plugin:acme-garage/garage` event of your resource; without it they answer `no-player`. `vehicles` (a read) may
use `ctx.player`, which the host sets only from a receipt it verified as evidence ("a player who sent some attested
event in the last 30 s in this call chain"), never from what the caller asserted.

| Path | What |
|---|---|
| `wit/acme-garage.wit` | the plugin's WIT package (`@vn plugin-service` interfaces) |
| `wit/acme-parking.wit` | a copy of the events of the resource that uses the plugin (`acme-parking`): `park` and `take` spend their receipts (`receipt=`, `receipt-bind` of the plate) |
| `build.rs` | generates the bindings (types, the `Garage` trait, the dispatcher) from `wit/` with the vn-idl plugin generator |
| `src/lib.rs` | the plugin: `Driver` (your database), `Garage` (domain rules), `export_plugin!` |
| `fuzz/` | generated cargo-fuzz targets, one per entry point, and their seed corpus (`fuzz/corpus/<target>/zero`) |

The bindings follow the WIT on every build. The fuzz targets and corpus are generated too and checked in (vn-idl's
`plugin_templates_are_fresh` test fails when they drift from the WIT); regenerate them after editing the WIT (from the
repository root):

```sh
vn-idl plugin --deps sdk/api sdk/templates/plugin-rust/wit --out /tmp/gen
cp -r /tmp/gen/fuzz/acme-garage/rust/. sdk/templates/plugin-rust/fuzz/
cp -r /tmp/gen/fuzz/acme-garage/corpus sdk/templates/plugin-rust/fuzz/
```

Build and test: `cargo build -p acme-garage-plugin` gives `libacme_garage_plugin.so`; `cargo test -p acme-garage-plugin`
calls the exported table the way the plugin host does. Fuzz (nightly; keep new findings out of the seed corpus):

```sh
cd sdk/templates/plugin-rust/fuzz
cargo +nightly fuzz run garage__park /tmp/garage-corpus corpus/garage__park -- -runs=200000
```

Deploying: list the library in world config with its SHA-256 and the manifest (`provides =
["acme:garage/garage"]`, plus any host interfaces, egress, `net.direct`, data and secrets it needs). The host runs it
in a plugin-host worker child by default; `isolation = "in-process"` is an explicit, full-trust opt-in refused for
plugins that declare secrets, egress or `net.direct`. The plugin host runs on Linux.
