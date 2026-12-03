// SPDX-License-Identifier: MIT OR Apache-2.0
// acme-garage (C++23): a template native plugin (non-normative, D11).
//
// The owner's vehicle storage behind three domain methods (park, vehicles, take) of `acme:garage/garage`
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
#include <tuple>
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

// The player a MUTATING call acts for: only the host-verified player of the receipt it spent (`@vn receipt=` on the
// function, `ctx.attested`). Never ctx.player: that is evidence of some attested event, not of this change (contracts P6
// revision 4.4 "Evidence", P8; W6secu-2). The WIT declares `@vn receipt=` the parking resource's park-request /
// take-request events (wit/acme-parking.wit) on park and take and binds the plate (`receipt-bind`).
std::optional<std::uint64_t> attested_player(const vn::CallCtx& ctx) {
    if (ctx.attested) return ctx.attested->player;
    return std::nullopt;
}

// The player a READ acts for: the attested player, else ctx.player, which the host sets only from a receipt it verified
// as evidence (never from what the caller asserted).
std::optional<std::uint64_t> reading_player(const vn::CallCtx& ctx) {
    if (ctx.attested) return ctx.attested->player;
    return ctx.player;
}

using ParkResult = vn::Result<void, GarageError>;
using TakeResult = vn::Result<Vehicle, GarageError>;

// An idempotency entry is scoped to the acting player and the method: a key chosen by one caller can never replay
// another player's (or another method's) answer.
using IdemKey = std::tuple<std::uint64_t, std::string, std::string>;

// The acme:garage/garage service over a Driver: the domain rules live here, the storage in the driver. Mutating
// methods hold the idempotency table's lock across look-up, write and record, so two deliveries of one call (a retry
// racing the original) are answered once. One lock serialises every mutation: fine for a template; a real plugin
// locks per key or lets its database dedupe (a unique (player, method, key) row in the same transaction).
class Garage final : public ::acme::garage::garage::Service {
public:
    explicit Garage(Driver& db) : db_(db) {}

    void park(vn::CallCtx ctx, Vehicle v, vn::Reply<ParkResult> reply) override {
        const auto player = attested_player(ctx);
        if (!player) return reply.send(std::unexpected(GarageError::NoPlayer));
        reply.send(once<ParkResult>(*player, "park", ctx.idem, [&] { return db_.insert(*player, v); }));
    }

    void vehicles(vn::CallCtx ctx, vn::Reply<vn::Result<std::vector<Vehicle>, GarageError>> reply) override {
        const auto player = reading_player(ctx);
        if (!player) return reply.send(std::unexpected(GarageError::NoPlayer));
        reply.send(db_.select(*player));
    }

    void take(vn::CallCtx ctx, std::string plate, vn::Reply<TakeResult> reply) override {
        const auto player = attested_player(ctx);
        if (!player) return reply.send(std::unexpected(GarageError::NoPlayer));
        reply.send(once<TakeResult>(*player, "take", ctx.idem, [&] { return db_.remove(*player, plate); }));
    }

private:
    using Outcome = std::variant<ParkResult, TakeResult>;

    // Runs `act` once per (player, method, key); a repeat gets the recorded outcome. An empty key is not deduped.
    template <class R, class F>
    R once(std::uint64_t player, const char* method, const std::string& key, F&& act) {
        if (key.empty()) return act();
        IdemKey k{player, method, key};
        std::lock_guard lk(m_);
        if (auto it = done_.find(k); it != done_.end()) {
            if (const R* r = std::get_if<R>(&it->second)) return *r;
            return std::unexpected(GarageError::Other);
        }
        R r = act();
        done_.emplace(k, Outcome{r});
        order_.push_back(std::move(k));
        while (order_.size() > kIdemKeys) {
            done_.erase(order_.front());
            order_.pop_front();
        }
        return r;
    }

    Driver& db_;
    std::mutex m_;
    std::deque<IdemKey> order_;
    std::map<IdemKey, Outcome> done_;
};

MemoryDriver g_driver;
Garage g_garage(g_driver);

} // namespace

VN_PLUGIN_DEFINE("acme-garage", "0.1.0", [](const vn::Host&) {
    return std::vector<vn_service_v1>{::acme::garage::garage::make_service(g_garage)};
})
