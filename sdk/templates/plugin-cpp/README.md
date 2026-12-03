<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# plugin-cpp: a native ViNetwork plugin in C++23

The same non-normative example as `plugin-rust` (D11): `acme-garage`, the owner's vehicle storage behind three
domain methods of `acme:garage/garage` (`park`, `vehicles`, `take`), over a mock database driver. C++23 mode with
C++20 idioms (Q-015), header-only `vn_plugin.hpp` (`vn::Result` = `std::expected`), nothing throws across the ABI.
Idempotency keys are scoped per (player, method, key) and held across look-up, write and record. As in `plugin-rust`,
`park` and `take` act only for `ctx.attested` (declare `@vn receipt=<your attest event>` on them) and `vehicles` may use
the host-verified `ctx.player` (contracts revision 4.4 P6 "Evidence").

| Path | What |
|---|---|
| `wit/acme-garage.wit` | the plugin's WIT package |
| `wit/acme-parking.wit` | a copy of the events of the resource that uses the plugin (`acme-parking`): `park` and `take` spend their receipts (`receipt=`, `receipt-bind` of the plate) |
| `gen/c/acme_garage.h`, `gen/cpp/acme_garage.hpp` | generated C and C++ bindings (checked in; do not edit) |
| `gen/fuzz/acme-garage/` | generated libFuzzer harnesses, one per entry point, and their seed corpus (checked in) |
| `src/garage.cpp` | the plugin: `Driver` (your database), `Garage` (domain rules), `VN_PLUGIN_DEFINE` |
| `tests/smoke.cpp` | calls the exported table the way the plugin host does |
| `plugin.map` | linker version script: the plugin exports `vn_plugin_query_v1` and nothing else |

A fresh checkout builds as is: `gen/` ships the generated files, and vn-idl's `plugin_templates_are_fresh` test fails
when they drift from `wit/`.

```sh
cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-14
cmake --build build
ctest --test-dir build            # smoke test + replay of every fuzz harness over its corpus
# libFuzzer (clang): cmake -S . -B fuzz -DCMAKE_CXX_COMPILER=clang++ -DVN_LIBFUZZER=ON && cmake --build fuzz
#                    ./fuzz/fuzz_garage__park /tmp/garage-corpus gen/fuzz/acme-garage/corpus/garage__park
```

Toolchains: `vn_plugin.hpp` needs `std::expected`. g++ ≥ 12 works. clang ≤ 18 cannot use libstdc++'s `<expected>`
(it reports `__cpp_concepts` 201907L; libstdc++ requires 202002L). Use clang ≥ 19, or clang with libc++
(`-stdlib=libc++`). With Ubuntu 24.04's clang 18 and libc++ the libFuzzer runtime still needs libstdc++ at link time:
`-DCMAKE_EXE_LINKER_FLAGS="-stdlib=libc++ -Wl,--no-as-needed,-l:libstdc++.so.6,--as-needed"`, plus
`-DCMAKE_CXX_FLAGS=-stdlib=libc++` (or `-nostdinc++ -isystem <libc++>/include/c++/v1`).

Outside the ViNetwork repository pass `-DVN_ABI_DIR=<sdk>/abi`. Regenerate after editing the WIT:

```sh
vn-idl plugin --deps <sdk>/api wit --out /tmp/gen
cp /tmp/gen/c/acme_garage.h gen/c/ && cp /tmp/gen/cpp/acme_garage.hpp gen/cpp/
rm -rf gen/fuzz/acme-garage/cpp gen/fuzz/acme-garage/corpus
cp -r /tmp/gen/fuzz/acme-garage/cpp /tmp/gen/fuzz/acme-garage/corpus gen/fuzz/acme-garage/
```

Deploy `build/libacme_garage.so` like the Rust template: world config lists it with its SHA-256 and manifest; it runs
in a plugin-host worker child (Linux) unless the operator opts it in-process.
