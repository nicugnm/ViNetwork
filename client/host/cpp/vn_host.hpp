// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn::host: the portable C++ host layer over both client ABIs (contracts rev 3 sec. 4.1 "client/host (vn::host)").
// Loads a Game Adapter at run time, creates the client core bound to it and pumps the core inside the adapter's
// frame callback (the safe point, ADR-0005 sec. 5). RAII owns every handle; errors are vn::Result (std::expected,
// contracts sec. 4.3); nothing throws (built with -fno-exceptions).
#pragma once

#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "vn_adapter.h"
#include "vn_client_core.h"

namespace vn {

struct Error {
    vn_status status = VN_E_INTERNAL;
    std::string message;
};
template <typename T> using Result = std::expected<T, Error>;

namespace host {

struct Options {
    std::string adapter_path;
    std::string adapter_config;
    uint64_t seed = 1;
    uint32_t core_flags = 0; // VN_CORE_FLAG_*
    std::string client_build = "vn-host";
};

// One adapter library + instance + core, wired together. Not copyable or movable: the adapter holds a pointer to
// this object as its callback user (ADR-0005 sec. 10), so it lives at a fixed address (created on the heap).
class Host {
  public:
    static Result<std::unique_ptr<Host>> create(const Options& options) noexcept;
    ~Host();
    Host(const Host&) = delete;
    Host& operator=(const Host&) = delete;
    Host(Host&&) = delete;
    Host& operator=(Host&&) = delete;

    // Host-driven frame (needs VN_CAP_HOST_STEP): advances the adapter, which calls back into pump().
    vn_status step(uint32_t dt_us) noexcept;
    // Starts a session with a connect token from the server's /join (VN_CORE_CONNECT_TOKEN_BYTES bytes) and the
    // SessionId returned with it (vn_core_connect_token, ABI 1.1).
    vn_status connect_token(std::span<const uint8_t> token, uint64_t session_id) noexcept;
    vn_status inject_panic() noexcept { return vn_core_debug_inject(core_, VN_CORE_FAULT_PANIC); }

    [[nodiscard]] vn_status last_pump_status() const noexcept { return last_pump_; }
    [[nodiscard]] const vn_core_pump_out& last_pump_out() const noexcept { return last_out_; }
    [[nodiscard]] uint64_t pumps() const noexcept { return pumps_; }
    [[nodiscard]] Result<vn_core_stats> stats() const noexcept;
    [[nodiscard]] std::string_view adapter_id() const noexcept { return adapter_id_; }

    static std::string last_error();

  private:
    Host() = default;
    static void on_frame(void* user, const vn_adapter_frame* frame) noexcept;

    void* library_ = nullptr;
    const vn_adapter_api* api_ = nullptr;
    vn_adapter_instance* instance_ = nullptr;
    vn_core* core_ = nullptr;
    vn_status last_pump_ = VN_OK;
    vn_core_pump_out last_out_{};
    uint64_t pumps_ = 0;
    std::string adapter_id_;
};

} // namespace host
} // namespace vn
