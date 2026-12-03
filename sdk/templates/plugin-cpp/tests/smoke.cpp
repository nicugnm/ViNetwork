// SPDX-License-Identifier: MIT OR Apache-2.0
// Calls the plugin's exported table exactly as the plugin host does (in-process or in a worker child): park, vehicles
// and take through `invoke`, idempotent retries, player separation, and a malformed argument refused without a
// completion.
#include "acme_garage.hpp"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <span>
#include <string>
#include <vector>

extern "C" const vn_plugin_v1* vn_plugin_query_v1(std::uint32_t host_abi_version, const vn_host_v1* host) noexcept;

namespace {

using ::acme::garage::types::GarageError;
using ::acme::garage::types::Vehicle;

std::map<std::uint64_t, std::pair<vn_status, std::vector<std::uint8_t>>> g_done;

void on_done(void*, std::uint64_t token, vn_status status, const std::uint8_t* data, std::size_t len) noexcept {
    g_done[token] = {status, std::vector<std::uint8_t>(data, data + len)};
}

int g_failures = 0;
#define CHECK(c)                                                                                                       \
    do {                                                                                                               \
        if (!(c)) {                                                                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c);                                 \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

const vn_service_v1* service() {
    static vn_host_v1 host{};
    host.struct_size = sizeof(host);
    host.abi_version = VN_PLUGIN_ABI_VERSION;
    const vn_plugin_v1* p = vn_plugin_query_v1(VN_PLUGIN_ABI_VERSION, &host);
    if (p == nullptr || p->service_count != 1) std::abort();
    return p->services[0];
}

template <class T>
std::vector<std::uint8_t> enc(const T& v) {
    vn::Writer w;
    vn::wire::Codec<T>::enc(w, v);
    auto b = w.bytes();
    return std::vector<std::uint8_t>(b.begin(), b.end());
}

// `attested`: the host spent a receipt of `player` for the call (ctx.attested); otherwise ctx.player is only evidence.
template <class T>
T call(std::uint64_t token, std::uint32_t fn, std::uint64_t player, const std::string& idem,
       const std::vector<std::uint8_t>& args, bool attested = true) {
    vn::CallCtx ctx;
    ctx.player = player;
    if (attested) {
        vn::Attested a;
        a.player = player;
        a.event_type = "acme:garage-ui/types.garage-op";
        ctx.attested = a;
    }
    ctx.idem = idem;
    ctx.call_id = idem;
    const vn_call_ctx raw = ctx.raw();
    const vn_service_v1* s = service();
    const vn_status st = s->invoke(s->self, fn, &raw, args.data(), args.size(), vn_completion{nullptr, token, &on_done});
    CHECK(st == VN_OK);
    CHECK(g_done.count(token) == 1 && g_done[token].first == VN_OK);
    auto r = vn::wire::decode<T>(std::span<const std::uint8_t>(g_done[token].second));
    if (!r) std::abort();
    return *r;
}

} // namespace

int main() {
    namespace g = ::acme::garage::garage;
    using ParkR = vn::Result<void, GarageError>;
    using ListR = vn::Result<std::vector<Vehicle>, GarageError>;
    using TakeR = vn::Result<Vehicle, GarageError>;
    const Vehicle car{"AB12", 7, 500};

    CHECK(call<ParkR>(1, g::kFnPark, 42, "k1", enc(car)).has_value());
    CHECK(call<ParkR>(2, g::kFnPark, 42, "k1", enc(car)).has_value()); // retry: answered once
    CHECK(call<ParkR>(3, g::kFnPark, 42, "k2", enc(car)) == ParkR(std::unexpected(GarageError::Duplicate)));
    CHECK(call<ListR>(4, g::kFnVehicles, 7, "", {}).value().empty()); // another player sees nothing
    CHECK(call<ListR>(5, g::kFnVehicles, 42, "", {}).value() == std::vector<Vehicle>{car});
    // Another player reusing player 42's key does not replay 42's answer: keys are scoped per player.
    const Vehicle other{"ZZ99", 8, 100};
    CHECK(call<ParkR>(10, g::kFnPark, 7, "k1", enc(other)).has_value());
    CHECK(call<ListR>(11, g::kFnVehicles, 7, "", {}).value() == std::vector<Vehicle>{other});
    CHECK(call<TakeR>(6, g::kFnTake, 42, "k3", enc(std::string("AB12"))).value() == car);
    CHECK(call<TakeR>(12, g::kFnTake, 42, "k3", enc(std::string("AB12"))).value() == car); // retried take
    CHECK(call<TakeR>(7, g::kFnTake, 42, "k4", enc(std::string("AB12"))) == TakeR(std::unexpected(GarageError::NotFound)));
    // R0-3 / W6secu-2: a mutating call never acts for ctx.player alone; a read may.
    CHECK(call<ParkR>(20, g::kFnPark, 77, "e1", enc(car), false) == ParkR(std::unexpected(GarageError::NoPlayer)));
    CHECK(call<TakeR>(21, g::kFnTake, 77, "e2", enc(std::string("AB12")), false) ==
          TakeR(std::unexpected(GarageError::NoPlayer)));
    CHECK(call<ListR>(22, g::kFnVehicles, 77, "", {}, false).value().empty());

    // A malformed argument is refused by the generated decoder and never completed.
    const vn_service_v1* s = service();
    vn::CallCtx ctx;
    const vn_call_ctx raw = ctx.raw();
    const std::uint8_t junk[] = {9, 0, 0};
    const vn_status st = s->invoke(s->self, g::kFnPark, &raw, junk, sizeof junk, vn_completion{nullptr, 99, &on_done});
    CHECK(st == VN_E_INVALID_ARGUMENT);
    CHECK(g_done.count(99) == 0);

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("acme-garage smoke: ok\n");
    return 0;
}
