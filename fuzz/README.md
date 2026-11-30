<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# ViNetwork fuzz targets

cargo-fuzz (libFuzzer) targets for the M1-gated entries of the threat model's fuzz list
(`instruction/spec/threat-model.md` §10). This directory is its own Cargo workspace: the root workspace never
builds it.

## Requirements

- a nightly toolchain and cargo-fuzz in user space: `rustup toolchain install nightly`, `cargo install cargo-fuzz`;
- Linux x86_64 (the targets use AddressSanitizer; FZ-26 uses Unix sockets).

## Running

```sh
# Every M1 target for 60 s each, in parallel (the PR smoke of §10). Build output, corpora and logs stay
# under $HOME/.cache/vinetwork unless CARGO_TARGET_DIR / VN_FUZZ_CORPUS / VN_FUZZ_LOGS say otherwise.
fuzz/run-smoke.sh 60

# One target, e.g. for longer (each target needs its crate-group feature, see Cargo.toml):
cd fuzz && cargo +nightly fuzz run fz07_authority --features repl -- -max_total_time=3600
```

Crash reproducers land in `artifacts/<target>/`. Raw `crash-*` files are git-ignored. A crash that is kept is
minimized (`-minimize_crash=1`), saved as a named `.bin` and described in a `.txt` next to it. It stays there
as a regression input until its fix lands.

## Targets

| Target | §10 | Crate(s) | Feature |
|---|---|---|---|
| `fz01_vnp_payload` | FZ-1 VNP payloads, all channels, both directions | `vn-proto` | `proto` |
| `fz02_netcode_handshake` | FZ-2 netcode handshake, stateful | `vn-net` | `net` |
| `fz03_rebind_path` | FZ-3 REBIND and path validation, spoofed sources (gateway side) | `vn-net` | `net` |
| `fz04_relay_admission` | FZ-4 relay admission, attack-mode allow-map (with the relay half of FZ-3) | `vn-relay` | `relay` |
| `fz06_bus_frames` | FZ-6 bus frames and messages, N and N−1, through the real receive pipeline | `vn-bus` | `bus` |
| `fz07_authority` | FZ-7 authority sequences with a Byzantine holder | `vn-repl` | `repl` |
| `fz12_cm_commands` | FZ-12 cell-manager state machine (the M1 placement input) | `vn-cell-manager` | `cm` |
| `fz13_crash_ring` | FZ-13 crash-ring decoder and Q5 attribution | `vn-server` | `server` |
| `fz22_client_stream` | FZ-22 malicious server → client core | `vn-client-core` | `client` |
| `fz25_control_pipe` | FZ-25 supervisor control pipes | `vn-server` | `server` |
| `fz26_mgmt` | FZ-26 management socket: parser, peer policy, live servers | `vn-mgmt` | `mgmt` |
| `fz27_checkpoint` | FZ-27 checkpoint batch decode, write validation, cold-start merge | `vn-store`, `vn-cell-manager` | `store` |

Each target's header comment lists its oracles beyond "no panic, no UB". Not yet covered: FZ-2's
differential oracle against `netcode.c` (it needs byte-exact reference vectors), and the M3/M4 parts of FZ-3
(relay links) and FZ-12 (layer placer).

## Licences

`libfuzzer-sys` is `(MIT OR Apache-2.0) AND NCSA`. `deny.toml` here allows NCSA for that crate only. The fuzz
binaries are never shipped. Check with `cargo deny --manifest-path fuzz/Cargo.toml check licenses bans sources`.
