// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn-adapter-stub: a C++23 Game Adapter that implements abi/vn_adapter.h v1.1 (ADR-0005) over a trivial in-memory
// world. Its purpose is to prove the header from C++ (contracts rev 3 sec. 4.1: "vn-adapter-stub C++, conformance"),
// not to simulate anything: entities are stored, never integrated.
//
// Deliberate differences from the mock, so the conformance suite exercises more paths:
//   * VN_CAP_ENTITY_OBJECT is not offered (spawning an object returns VN_E_UNSUPPORTED);
//   * VN_CAP_VELOCITY is offered as [ASSUMED] (exercises the provenance path, ADR-0005 sec. 8);
//   * VN_CAP_NATIVES_INVOKE is not offered (natives_invoke and natives_file return VN_E_UNSUPPORTED);
//   * no consent prompt (the v1.1 consent entries are NULL), so the core never grants consent-gated capabilities.
//
// Dialect (contracts sec. 4.3): C++23 compile mode, C++20 idioms plus std::expected; built with -fno-exceptions and
// -fno-rtti; every ABI entry point is noexcept (the header's noexcept function-pointer types enforce it). RAII owns
// the instance; nothing unwinds across the ABI.
#define VN_ADAPTER_IMPLEMENTATION 1
#include "vn_adapter.h"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace vn::stub {
namespace {

template <typename T> using Result = std::expected<T, vn_status>;

constexpr std::string_view kId = "stub";
constexpr std::string_view kVersion = "0.0.0";
constexpr std::string_view kSourceConfirmed = "synthetic: vn-adapter-stub stub_adapter.cpp (behaviour defined here)";
constexpr std::string_view kSourceAssumed =
    "synthetic: offered as [ASSUMED] on purpose to exercise the provenance path (ADR-0005 sec. 8)";
constexpr std::string_view kSourceAbsent = "not offered by vn-adapter-stub";
constexpr uint32_t kDefaultMaxEntities = 1024;
constexpr uint32_t kMaxEntitiesLimit = 65536;
constexpr float kMaxCoord = 8192.0f; // [INVENTED] stub map bound
constexpr uint64_t kUnknownModel = UINT64_MAX;

constexpr uint64_t kSupported = VN_CAP_BIT(VN_CAP_ENTITY_PED) | VN_CAP_BIT(VN_CAP_ENTITY_VEHICLE) |
                                VN_CAP_BIT(VN_CAP_TRANSFORM_READ) | VN_CAP_BIT(VN_CAP_TRANSFORM_WRITE) |
                                VN_CAP_BIT(VN_CAP_VELOCITY) | VN_CAP_BIT(VN_CAP_LOCAL_PLAYER) |
                                VN_CAP_BIT(VN_CAP_HOST_STEP) | VN_CAP_BIT(VN_CAP_DETERMINISTIC);
constexpr uint64_t kConfirmed = kSupported & ~VN_CAP_BIT(VN_CAP_VELOCITY);

constexpr vn_str to_vn(std::string_view s) noexcept { return vn_str{s.data(), s.size()}; }

bool finite(const vn_vec3& v) noexcept { return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z); }
bool valid(const vn_transform& t) noexcept {
    return finite(t.position) && finite(t.velocity) && std::isfinite(t.rotation.x) && std::isfinite(t.rotation.y) &&
           std::isfinite(t.rotation.z) && std::isfinite(t.rotation.w) && std::fabs(t.position.x) <= kMaxCoord &&
           std::fabs(t.position.y) <= kMaxCoord && std::fabs(t.position.z) <= kMaxCoord;
}

struct Entity {
    vn_entity_kind kind;
    uint64_t model;
    vn_transform transform;
    bool remote;
    bool local_player;
};

struct Slot {
    uint32_t generation = 1;
    std::optional<Entity> entity;
};

// Write `value` into a caller struct up to the caller's struct_size (ADR-0005 sec. 2).
template <typename T> vn_status write_sized(T* out, T value, uint32_t v1_size) noexcept {
    uint32_t caller = 0;
    std::memcpy(&caller, out, sizeof caller);
    if (caller < v1_size) {
        return VN_E_INVALID_ARGUMENT;
    }
    const uint32_t n = caller < sizeof(T) ? caller : static_cast<uint32_t>(sizeof(T));
    value.struct_size = n;
    std::memcpy(out, &value, n);
    return VN_OK;
}

class Instance {
  public:
    static Result<std::unique_ptr<Instance>> create(const vn_adapter_create_info& ci) noexcept {
        uint32_t max_entities = kDefaultMaxEntities;
        if (ci.config.len > 0) {
            if (ci.config.ptr == nullptr || ci.config.len > 256) {
                return std::unexpected(VN_E_INVALID_ARGUMENT);
            }
            // Only "max_entities=<n>" is understood; anything else is refused (strict, like the mock).
            std::string_view text(ci.config.ptr, ci.config.len);
            constexpr std::string_view key = "max_entities=";
            if (!text.starts_with(key)) {
                return std::unexpected(VN_E_INVALID_ARGUMENT);
            }
            uint64_t n = 0;
            const std::string_view digits = text.substr(key.size());
            if (digits.empty() || digits.size() > 6) {
                return std::unexpected(VN_E_INVALID_ARGUMENT);
            }
            for (char c : digits) {
                if (c < '0' || c > '9') {
                    return std::unexpected(VN_E_INVALID_ARGUMENT);
                }
                n = n * 10 + static_cast<uint64_t>(c - '0');
            }
            if (n < 1 || n > kMaxEntitiesLimit) {
                return std::unexpected(VN_E_INVALID_ARGUMENT);
            }
            max_entities = static_cast<uint32_t>(n);
        }
        std::unique_ptr<Instance> inst(new (std::nothrow) Instance(max_entities, ci.log, ci.log_user));
        if (!inst) {
            return std::unexpected(VN_E_LIMIT);
        }
        vn_transform spawn{};
        spawn.rotation.w = 1.0f;
        auto lp = inst->insert(Entity{VN_ENTITY_KIND_PED, 1, spawn, false, true});
        if (!lp) {
            return std::unexpected(lp.error());
        }
        inst->local_player_ = *lp;
        inst->log(VN_LOG_INFO, "vn-adapter-stub created");
        return inst;
    }

    [[nodiscard]] bool on_game_thread() const noexcept { return std::this_thread::get_id() == thread_; }
    [[nodiscard]] bool in_callback() const noexcept { return in_callback_; }

    vn_status set_callback(vn_adapter_frame_fn fn, void* user) noexcept {
        if (in_callback_) {
            return VN_E_STATE;
        }
        callback_ = fn;
        callback_user_ = fn != nullptr ? user : nullptr;
        return VN_OK;
    }

    vn_status step(uint32_t dt_us) noexcept {
        if (in_callback_) {
            return VN_E_STATE;
        }
        time_us_ += dt_us;
        const vn_adapter_frame frame{sizeof(vn_adapter_frame), VN_FRAME_FLAG_WORLD_READY, frame_index_, time_us_,
                                     dt_us, 0};
        ++frame_index_;
        if (callback_ != nullptr) {
            in_callback_ = true;
            callback_(callback_user_, &frame);
            in_callback_ = false;
        }
        return VN_OK;
    }

    Result<vn_adapter_handle> spawn(const vn_spawn_desc& d) noexcept {
        switch (d.kind) {
        case VN_ENTITY_KIND_PED:
        case VN_ENTITY_KIND_VEHICLE:
            break;
        case VN_ENTITY_KIND_OBJECT:
            return std::unexpected(VN_E_UNSUPPORTED);
        default:
            return std::unexpected(VN_E_INVALID_ARGUMENT);
        }
        if (d.model == 0 || !valid(d.transform)) {
            return std::unexpected(VN_E_INVALID_ARGUMENT);
        }
        if (d.model == kUnknownModel) {
            return std::unexpected(VN_E_NOT_FOUND);
        }
        return insert(Entity{d.kind, d.model, d.transform, (d.flags & VN_SPAWN_FLAG_REMOTE) != 0, false});
    }

    vn_status despawn(vn_adapter_handle h) noexcept {
        Slot* s = find(h);
        if (s == nullptr) {
            return VN_E_NOT_FOUND;
        }
        if (s->entity->local_player) {
            return VN_E_STATE;
        }
        s->entity.reset();
        --live_;
        if (s->generation < UINT32_MAX) {
            ++s->generation;
            free_.push_back(static_cast<uint32_t>(s - slots_.data()));
        } // else: retired forever, so handles are never reused (ADR-0005 sec. 3)
        return VN_OK;
    }

    Result<vn_transform> get(vn_adapter_handle h) const noexcept {
        const Slot* s = find(h);
        if (s == nullptr) {
            return std::unexpected(VN_E_NOT_FOUND);
        }
        return s->entity->transform;
    }

    vn_status set(vn_adapter_handle h, const vn_transform& t) noexcept {
        if (!valid(t)) {
            return VN_E_INVALID_ARGUMENT;
        }
        Slot* s = find(h);
        if (s == nullptr) {
            return VN_E_NOT_FOUND;
        }
        s->entity->transform = t;
        return VN_OK;
    }

    [[nodiscard]] vn_adapter_handle local_player() const noexcept { return local_player_; }

  private:
    Instance(uint32_t max_entities, vn_adapter_log_fn log_fn, void* log_user) noexcept
        : thread_(std::this_thread::get_id()), max_entities_(max_entities), log_(log_fn), log_user_(log_user) {}

    void log(uint32_t level, std::string_view msg) const noexcept {
        if (log_ != nullptr) {
            log_(log_user_, level, to_vn(msg));
        }
    }

    static constexpr vn_adapter_handle encode(uint32_t slot, uint32_t generation) noexcept {
        return (static_cast<uint64_t>(generation) << 32) | (static_cast<uint64_t>(slot) + 1);
    }

    Result<vn_adapter_handle> insert(Entity e) noexcept {
        if (live_ >= max_entities_) {
            return std::unexpected(VN_E_LIMIT);
        }
        uint32_t slot = 0;
        if (!free_.empty()) {
            slot = free_.back();
            free_.pop_back();
        } else {
            slot = static_cast<uint32_t>(slots_.size());
            slots_.emplace_back(); // -fno-exceptions: allocation failure aborts, which is the intended policy
        }
        slots_[slot].entity = e;
        ++live_;
        return encode(slot, slots_[slot].generation);
    }

    Slot* find(vn_adapter_handle h) noexcept { return const_cast<Slot*>(std::as_const(*this).find(h)); }
    const Slot* find(vn_adapter_handle h) const noexcept {
        const uint32_t low = static_cast<uint32_t>(h & 0xFFFFFFFFu);
        const uint32_t generation = static_cast<uint32_t>(h >> 32);
        if (low == 0 || low > slots_.size()) {
            return nullptr;
        }
        const Slot& s = slots_[low - 1];
        return (s.generation == generation && s.entity.has_value()) ? &s : nullptr;
    }

    std::thread::id thread_;
    uint32_t max_entities_;
    vn_adapter_log_fn log_;
    void* log_user_;
    std::vector<Slot> slots_;
    std::vector<uint32_t> free_;
    uint32_t live_ = 0;
    vn_adapter_handle local_player_ = VN_ADAPTER_HANDLE_NONE;
    vn_adapter_frame_fn callback_ = nullptr;
    void* callback_user_ = nullptr;
    bool in_callback_ = false;
    uint64_t frame_index_ = 0;
    uint64_t time_us_ = 0;
};

// Pointer checks shared by every entry point (ADR-0005 sec. 6).
Result<Instance*> checked(const vn_adapter_instance* p, bool world) noexcept {
    if (p == nullptr) {
        return std::unexpected(VN_E_INVALID_ARGUMENT);
    }
    auto* inst = reinterpret_cast<Instance*>(const_cast<vn_adapter_instance*>(p));
    if (!inst->on_game_thread()) {
        return std::unexpected(VN_E_WRONG_THREAD);
    }
    if (world && !inst->in_callback()) {
        return std::unexpected(VN_E_NOT_SAFE_POINT);
    }
    return inst;
}

// ---- the table entries ------------------------------------------------------------------------------------------

vn_status get_info(vn_adapter_info* out) noexcept {
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    const vn_adapter_info info{0, VN_ADAPTER_ABI_VERSION, to_vn(kId), to_vn(kVersion), to_vn("")};
    return write_sized(out, info, 56);
}

vn_status create(const vn_adapter_create_info* info, vn_adapter_instance** out) noexcept {
    if (info == nullptr || out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    *out = nullptr;
    if (info->struct_size < 48) {
        return VN_E_INVALID_ARGUMENT;
    }
    if (VN_ADAPTER_ABI_MAJOR_OF(info->host_abi_version) != VN_ADAPTER_ABI_MAJOR) {
        return VN_E_VERSION;
    }
    auto inst = Instance::create(*info);
    if (!inst) {
        return inst.error();
    }
    *out = reinterpret_cast<vn_adapter_instance*>(inst->release());
    return VN_OK;
}

void destroy(vn_adapter_instance* p) noexcept {
    if (p == nullptr) {
        return;
    }
    auto* inst = reinterpret_cast<Instance*>(p);
    if (!inst->on_game_thread() || inst->in_callback()) {
        return; // refuse and leak rather than free a running instance (ADR-0005 sec. 6)
    }
    std::unique_ptr<Instance> owned(inst);
}

vn_status get_capabilities(const vn_adapter_instance* p, vn_adapter_caps* out) noexcept {
    auto inst = checked(p, false);
    if (!inst) {
        return inst.error();
    }
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    return write_sized(out, vn_adapter_caps{0, 0, kSupported, kConfirmed}, 24);
}

vn_status get_capability_info(const vn_adapter_instance* p, vn_capability cap, vn_adapter_cap_info* out) noexcept {
    auto inst = checked(p, false);
    if (!inst) {
        return inst.error();
    }
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    const uint64_t bit = cap < 64 ? VN_CAP_BIT(cap) : 0;
    vn_adapter_cap_info info{0, VN_PROVENANCE_UNKNOWN, to_vn(kSourceAbsent)};
    if ((kConfirmed & bit) != 0) {
        info.provenance = VN_PROVENANCE_CONFIRMED;
        info.source = to_vn(kSourceConfirmed);
    } else if ((kSupported & bit) != 0) {
        info.provenance = VN_PROVENANCE_ASSUMED;
        info.source = to_vn(kSourceAssumed);
    }
    return write_sized(out, info, 24);
}

vn_status set_frame_callback(vn_adapter_instance* p, vn_adapter_frame_fn fn, void* user) noexcept {
    auto inst = checked(p, false);
    return inst ? (*inst)->set_callback(fn, user) : inst.error();
}

vn_status step(vn_adapter_instance* p, uint32_t dt_us) noexcept {
    auto inst = checked(p, false);
    return inst ? (*inst)->step(dt_us) : inst.error();
}

vn_status entity_spawn(vn_adapter_instance* p, const vn_spawn_desc* desc, vn_adapter_handle* out) noexcept {
    auto inst = checked(p, true);
    if (!inst) {
        return inst.error();
    }
    if (desc == nullptr || out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    *out = VN_ADAPTER_HANDLE_NONE;
    if (desc->struct_size < 64) {
        return VN_E_INVALID_ARGUMENT;
    }
    auto h = (*inst)->spawn(*desc);
    if (!h) {
        return h.error();
    }
    *out = *h;
    return VN_OK;
}

vn_status entity_despawn(vn_adapter_instance* p, vn_adapter_handle h) noexcept {
    auto inst = checked(p, true);
    return inst ? (*inst)->despawn(h) : inst.error();
}

vn_status entity_get_transform(vn_adapter_instance* p, vn_adapter_handle h, vn_transform* out) noexcept {
    auto inst = checked(p, true);
    if (!inst) {
        return inst.error();
    }
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    auto t = (*inst)->get(h);
    if (!t) {
        return t.error();
    }
    *out = *t;
    return VN_OK;
}

vn_status entity_set_transform(vn_adapter_instance* p, vn_adapter_handle h, const vn_transform* t) noexcept {
    auto inst = checked(p, true);
    if (!inst) {
        return inst.error();
    }
    if (t == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    return (*inst)->set(h, *t);
}

vn_status get_local_player(vn_adapter_instance* p, vn_adapter_handle* out) noexcept {
    auto inst = checked(p, true);
    if (!inst) {
        return inst.error();
    }
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    *out = (*inst)->local_player();
    return VN_OK;
}

vn_status natives_invoke(vn_adapter_instance* p, uint64_t, const vn_value*, uint32_t, vn_value*) noexcept {
    auto inst = checked(p, true);
    return inst ? VN_E_UNSUPPORTED : inst.error(); // natives_file says the stub has none (ADR-0006 sec. 7)
}

// v1.1: the stub offers no natives (no VN_CAP_NATIVES_INVOKE), so it has no natives file either.
vn_status natives_file(const vn_adapter_instance* p, vn_str* out) noexcept {
    auto inst = checked(p, false);
    if (!inst) {
        return inst.error();
    }
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    *out = vn_str{nullptr, 0};
    return VN_E_UNSUPPORTED;
}

constexpr vn_adapter_api kApi{
    sizeof(vn_adapter_api),
    VN_ADAPTER_ABI_VERSION,
    &get_info,
    &create,
    &destroy,
    &get_capabilities,
    &get_capability_info,
    &set_frame_callback,
    &step,
    &entity_spawn,
    &entity_despawn,
    &entity_get_transform,
    &entity_set_transform,
    &get_local_player,
    &natives_invoke,
    // v1.1
    &natives_file,
    nullptr, // consent_prompt: the stub cannot show a prompt, so consent-gated capabilities are never granted
    nullptr, // consent_poll
    nullptr, // consent_indicator
};

} // namespace
} // namespace vn::stub

extern "C" VN_ADAPTER_EXPORT vn_status vn_adapter_query(uint32_t host_abi_version, const vn_adapter_api** out) noexcept {
    if (out == nullptr) {
        return VN_E_INVALID_ARGUMENT;
    }
    if (VN_ADAPTER_ABI_MAJOR_OF(host_abi_version) != VN_ADAPTER_ABI_MAJOR) {
        *out = nullptr;
        return VN_E_VERSION;
    }
    *out = &vn::stub::kApi;
    return VN_OK;
}
