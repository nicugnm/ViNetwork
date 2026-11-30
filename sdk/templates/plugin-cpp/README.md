<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# plugin-cpp: a native ViNetwork plugin in C++23

The same non-normative example as `plugin-rust` (D11): `acme-garage`, the owner's vehicle storage behind three
domain methods of `acme:garage/garage`, over a mock database driver. C++23 mode with C++20 idioms (Q-015), header-only
`vn_plugin.hpp` (`vn::Result` = `std::expected`), nothing throws across the ABI.

| Path | What |
|---|---|
| `wit/acme-garage.wit` | the plugin's WIT package |
| `gen/c/acme_garage.h`, `gen/cpp/acme_garage.hpp` | generated C and C++ bindings (do not edit) |
| `gen/fuzz/acme-garage/` | generated libFuzzer harnesses, one per entry point, and their seed corpus |
| `src/garage.cpp` | the plugin: `Driver` (your database), `Garage` (domain rules), `VN_PLUGIN_DEFINE` |
| `tests/smoke.cpp` | calls the exported table the way the plugin host does |

```sh
cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-14
cmake --build build
ctest --test-dir build            # smoke test + replay of every fuzz harness over its corpus
# libFuzzer (clang): cmake -S . -B fuzz -DCMAKE_CXX_COMPILER=clang++ -DVN_LIBFUZZER=ON
```

Outside the ViNetwork repository pass `-DVN_ABI_DIR=<sdk>/abi`. Regenerate after editing the WIT:

```sh
vn-idl plugin --deps <sdk>/api wit --out /tmp/gen
cp /tmp/gen/c/acme_garage.h gen/c/ && cp /tmp/gen/cpp/acme_garage.hpp gen/cpp/
cp -r /tmp/gen/fuzz/acme-garage/cpp /tmp/gen/fuzz/acme-garage/corpus gen/fuzz/acme-garage/
```

Deploy `build/libacme_garage.so` like the Rust template: world config lists it with its SHA-256 and manifest; it runs
in a plugin-host worker child unless the operator opts it in-process.
