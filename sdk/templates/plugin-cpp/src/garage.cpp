// SPDX-License-Identifier: MIT OR Apache-2.0
// acme-garage (C++23): a template native plugin (non-normative, D11).
//
// The owner's vehicle storage behind three domain methods (park, list, take) of `acme:garage/garage`
// (wit/acme-garage.wit). Nothing database-shaped crosses the interface: no SQL, no query strings, no connection
// handles, so a resource granted `plugin:acme-garage/garage` can do exactly these three things. `Driver` is where a
// real plugin talks to its database (any engine, credentials from secrets/plugins/acme-garage/); the template ships
// `MemoryDriver`, an in-memory mock.
//
// The host already checked the caller's grant, validated the arguments against the WIT and verified any receipt. This
// plugin still acts only for the acting player, answers retries with the same idempotency key once (calls are
// at-least-once), and never blocks invoke for long. Nothing may throw across the ABI: the generated dispatchers catch
// everything and an unsent vn::Reply completes with VN_E_INTERNAL.
//
// Regenerate the bindings after editing the WIT: `vn-idl plugin --deps <sdk>/api wit --out gen`.
#include "acme_garage.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

namespace {

using ::acme::garage::types::GarageError;
using ::acme::garage::types::Vehicle;

// Vehicles one player may park, and idempotency keys remembered [INVENTED example policy].
constexpr std::size_t kPerPlayer = 10;
constexpr std::size_t kIdemKeys = 4096;

// The database the plugin talks to. Implement it over your client library; keep each method one transaction.
class Driver {
public:
    virtual ~Driver() = default;
    virtual vn::Result<void, GarageError> insert(std::uint64_t player, const Vehicle& v) = 0;
    virtual vn::Result<std::vector<Vehicle>, GarageError> select(std::uint64_t player) = 0;
    virtual vn::Result<Vehicle, GarageError> remove(std::uint64_t player, const std::string& plate) = 0;
};

// An in-memory stand-in for a database table garage(player, plate, model, fuel).
class MemoryDriver final : public Driver {
public:
    vn::Result<void, GarageError> insert(std::uint64_t player, const Vehicle& v) override {
        std::lock_guard lk(m_);
        auto& mine = rows_[player];
        if (mine.contains(v.plate)) return std::unexpected(GarageError::Duplicate);
        if (mine.size() >= kPerPlayer) return std::unexpected(GarageError::Full);
        mine.emplace(v.plate, v);
        return {};
    }
    vn::Result<std::vector<Vehicle>, GarageError> select(std::uint64_t player) override {
        std::lock_guard lk(m_);
        std::vector<Vehicle> out;
        if (auto it = rows_.find(player); it != rows_.end())
            for (const auto& [plate, v] : it->second) out.push_back(v);
        return out;
    }
    vn::Result<Vehicle, GarageError> remove(std::uint64_t player, const std::string& plate) override {
        std::lock_guard lk(m_);
        auto it = rows_.find(player);
        if (it == rows_.end()) return std::unexpected(GarageError::NotFound);
        auto v = it->second.find(plate);
        if (v == it->second.end()) return std::unexpected(GarageError::NotFound);
        Vehicle out = v->second;
        it->second.erase(v);
        return out;
    }

private:
    std::mutex m_;
    std::map<std::uint64_t, std::map<std::string, Vehicle>> rows_;
};

// The player a call acts for: the host-verified player of a receipt, else the asserted one.
std::optional<std::uint64_t> acting_player(const vn::CallCtx& ctx) {
    if (ctx.attested) return ctx.attested->player;
    return ctx.player;
}

using Outcome = std::variant<vn::Result<void, GarageError>, vn::Result<Vehicle, GarageError>>;

class Garage final : public ::acme::garage::garage::Service {
public:
    explicit Garage(Driver& db) : db_(db) {}

    void park(vn::CallCtx ctx, Vehicle v, vn::Reply<vn::Result<void, GarageError>> reply) override {
        const auto player = acting_player(ctx);
        if (!player) return reply.send(std::unexpected(GarageError::NoPlayer));
        if (auto o = replay(ctx.idem); o && std::holds_alternative<vn::Result<void, GarageError>>(*o))
            return reply.send(std::get<vn::Result<void, GarageError>>(*o));
        auto r = db_.insert(*player, v);
        remember(ctx.idem, r);
        reply.send(r);
    }

    void list(vn::CallCtx ctx, vn::Reply<vn::Result<std::vector<Vehicle>, GarageError>> reply) override {
        const auto player = acting_player(ctx);
        if (!player) return reply.send(std::unexpected(GarageError::NoPlayer));
        reply.send(db_.select(*player));
    }

    void take(vn::CallCtx ctx, std::string plate, vn::Reply<vn::Result<Vehicle, GarageError>> reply) override {
        const auto player = acting_player(ctx);
        if (!player) return reply.send(std::unexpected(GarageError::NoPlayer));
        if (auto o = replay(ctx.idem); o && std::holds_alternative<vn::Result<Vehicle, GarageError>>(*o))
            return reply.send(std::get<vn::Result<Vehicle, GarageError>>(*o));
        auto r = db_.remove(*player, plate);
        remember(ctx.idem, r);
        reply.send(r);
    }

private:
    std::optional<Outcome> replay(const std::string& key) {
        if (key.empty()) return std::nullopt;
        std::lock_guard lk(m_);
        auto it = done_.find(key);
        if (it == done_.end()) return std::nullopt;
        return it->second;
    }
    void remember(const std::string& key, Outcome o) {
        if (key.empty()) return;
        std::lock_guard lk(m_);
        if (done_.insert_or_assign(key, std::move(o)).second) order_.push_back(key);
        while (order_.size() > kIdemKeys) {
            done_.erase(order_.front());
            order_.pop_front();
        }
    }

    Driver& db_;
    std::mutex m_;
    std::deque<std::string> order_;
    std::unordered_map<std::string, Outcome> done_;
};

MemoryDriver g_driver;
Garage g_garage(g_driver);

} // namespace

VN_PLUGIN_DEFINE("acme-garage", "0.1.0", [](const vn::Host&) {
    return std::vector<vn_service_v1>{::acme::garage::garage::make_service(g_garage)};
})
