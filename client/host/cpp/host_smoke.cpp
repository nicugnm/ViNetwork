// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn_host_smoke: C++ host + vn-client-core staticlib + an adapter loaded at run time (ADR-0001 rev 4 follow-up 4).
//
//   vn_host_smoke <adapter library> [--frames N] [--realtime] [--token-file F [--session N]] [--inject-panic]
//
// Checks vn_core_connect_token first (a token of the wrong size fails with VN_E_INVALID_ARGUMENT), optionally
// connects with a raw 2,048-byte token file, then
// pumps N host-driven frames at 60 Hz (sleeping between frames with --realtime). With --inject-panic it injects a
// Rust panic half-way: the call must return VN_E_PANIC, the core must report FAULTED, and the host must keep
// stepping the adapter (pump then returns VN_E_FAULTED). Exit 0 when every expectation held.
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "vn_host.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: %s <adapter> [--frames N] [--realtime] [--token-file F [--session N]] [--inject-panic]\n",
                     argv[0]);
        return 2;
    }
    vn::host::Options opt;
    opt.adapter_path = argv[1];
    long frames = 600;
    bool realtime = false;
    bool inject = false;
    std::string token_file;
    uint64_t session = 0;
    for (int i = 2; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (a == "--frames" && i + 1 < argc) {
            frames = std::strtol(argv[++i], nullptr, 10);
        } else if (a == "--realtime") {
            realtime = true;
        } else if (a == "--inject-panic") {
            inject = true;
        } else if (a == "--token-file" && i + 1 < argc) {
            token_file = argv[++i];
        } else if (a == "--session" && i + 1 < argc) {
            session = std::strtoull(argv[++i], nullptr, 10);
        } else {
            std::fprintf(stderr, "unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (inject) {
        opt.core_flags |= VN_CORE_FLAG_ALLOW_FAULT_INJECTION;
    }
    auto host = vn::host::Host::create(opt);
    if (!host) {
        std::fprintf(stderr, "host: %s (%d)\n", host.error().message.c_str(), host.error().status);
        return 2;
    }
    auto& h = **host;
    int failures = 0;
    {
        const std::array<uint8_t, 16> short_token{};
        if (const vn_status s = h.connect_token(short_token, 0); s != VN_E_INVALID_ARGUMENT) {
            std::fprintf(stderr, "a 16-byte token returned %d, want VN_E_INVALID_ARGUMENT\n", s);
            ++failures;
        }
    }
    if (!token_file.empty()) {
        std::vector<uint8_t> token(VN_CORE_CONNECT_TOKEN_BYTES + 1);
        std::FILE* f = std::fopen(token_file.c_str(), "rb");
        const size_t n = f != nullptr ? std::fread(token.data(), 1, token.size(), f) : 0;
        if (f != nullptr) {
            std::fclose(f);
        }
        token.resize(n);
        if (h.connect_token(token, session) != VN_OK) {
            std::fprintf(stderr, "connect: %s\n", vn::host::Host::last_error().c_str());
            return 1;
        }
    }
    const auto start = std::chrono::steady_clock::now();
    for (long f = 0; f < frames; ++f) {
        if (vn_status s = h.step(16667); s != VN_OK) {
            std::fprintf(stderr, "adapter step failed at frame %ld: %d\n", f, s);
            return 1;
        }
        const bool faulted_phase = inject && f > frames / 2;
        const vn_status want = faulted_phase ? VN_E_FAULTED : VN_OK;
        if (h.last_pump_status() != want) {
            std::fprintf(stderr, "frame %ld: pump returned %d, want %d (%s)\n", f, h.last_pump_status(), want,
                         vn::host::Host::last_error().c_str());
            ++failures;
            break;
        }
        if (inject && f == frames / 2) {
            const vn_status s = h.inject_panic();
            if (s != VN_E_PANIC) {
                std::fprintf(stderr, "inject_panic returned %d, want VN_E_PANIC\n", s);
                ++failures;
            }
            auto st = h.stats();
            if (!st || st->state != VN_CORE_STATE_FAULTED) {
                std::fprintf(stderr, "core not FAULTED after the injected panic\n");
                ++failures;
            }
        }
        if (realtime) {
            std::this_thread::sleep_until(start + std::chrono::microseconds(16667 * (f + 1)));
        }
    }
    const auto st = h.stats();
    std::printf("vn_host_smoke adapter=%.*s frames=%ld pumps=%llu state=%u spawns=%llu datagrams_in=%llu\n",
                static_cast<int>(h.adapter_id().size()), h.adapter_id().data(), frames,
                static_cast<unsigned long long>(h.pumps()), st ? st->state : 99u,
                st ? static_cast<unsigned long long>(st->spawns) : 0ull,
                st ? static_cast<unsigned long long>(st->datagrams_in) : 0ull);
    if (h.pumps() != static_cast<uint64_t>(frames)) {
        std::fprintf(stderr, "pumped %llu times for %ld frames\n", static_cast<unsigned long long>(h.pumps()), frames);
        ++failures;
    }
    return failures == 0 ? 0 : 1;
}
