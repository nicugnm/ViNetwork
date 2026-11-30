// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn_adapter_conformance: the Game Adapter ABI conformance suite (ADR-0005 sec. 12).
//
//   vn_adapter_conformance <adapter shared library> [--model <id>] [--unknown-model <id>]
//
// Loads the library at run time (dlopen / LoadLibrary), resolves vn_adapter_query and checks the contract of
// abi/vn_adapter.h v1.1: version negotiation, struct_size rules, info strings, capability masks and provenance,
// lifecycle and re-entrancy, safe-point and thread enforcement, spawn/despawn/get/set per supported kind, stale and
// garbage handles, non-finite refusal, the local player, natives, callback removal and, with VN_CAP_DETERMINISTIC,
// two identical runs; v1.1: the natives file and the consent entries (all or none present, safe point only,
// argument refusal, prompt -> pending -> decided -> ticket forgotten, no grant within 500 ms). Tests that need
// host-driven frames are skipped (and reported) without VN_CAP_HOST_STEP.
// Exit status: 0 all checks passed, 1 a check failed, 2 usage or load error.
//
// C++23 with C++20 idioms (contracts rev 3 sec. 4.3); built with -fno-exceptions -fno-rtti.
#include "vn_adapter.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

// ---- run-time loading (RAII) ------------------------------------------------------------------------------------
class Library {
  public:
    explicit Library(const char* path) noexcept {
#if defined(_WIN32)
        handle_ = static_cast<void*>(LoadLibraryA(path));
#else
        handle_ = dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
    }
    Library(const Library&) = delete;
    Library& operator=(const Library&) = delete;
    ~Library() {
        if (handle_ != nullptr) {
#if defined(_WIN32)
            FreeLibrary(static_cast<HMODULE>(handle_));
#else
            dlclose(handle_);
#endif
        }
    }
    [[nodiscard]] bool ok() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] vn_adapter_query_fn query() const noexcept {
#if defined(_WIN32)
        auto sym = GetProcAddress(static_cast<HMODULE>(handle_), VN_ADAPTER_QUERY_SYMBOL);
        return reinterpret_cast<vn_adapter_query_fn>(sym);
#else
        return reinterpret_cast<vn_adapter_query_fn>(dlsym(handle_, VN_ADAPTER_QUERY_SYMBOL));
#endif
    }
    static std::string error() {
#if defined(_WIN32)
        return "LoadLibrary failed (" + std::to_string(GetLastError()) + ")";
#else
        const char* e = dlerror();
        return e != nullptr ? e : "dlopen failed";
#endif
    }

  private:
    void* handle_ = nullptr;
};

// ---- tiny check harness -----------------------------------------------------------------------------------------
int g_failures = 0;
int g_checks = 0;
int g_skips = 0;
std::string g_section;

void check(bool ok, const char* what, long long got = 0, long long want = 0) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::fprintf(stderr, "FAIL [%s] %s (got %lld, want %lld)\n", g_section.c_str(), what, got, want);
    }
}
void check_status(vn_status got, vn_status want, const char* what) { check(got == want, what, got, want); }
void section(const char* name) {
    g_section = name;
    std::printf("-- %s\n", name);
}
void skip(const char* why) {
    ++g_skips;
    std::printf("SKIP [%s] %s\n", g_section.c_str(), why);
}

bool valid_utf8(vn_str s) {
    if (s.len == 0) {
        return true;
    }
    if (s.ptr == nullptr) {
        return false;
    }
    const auto* p = reinterpret_cast<const unsigned char*>(s.ptr);
    size_t i = 0;
    while (i < s.len) {
        const unsigned char c = p[i];
        size_t n = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 0;
        if (n == 0 || i + n > s.len) {
            return false;
        }
        for (size_t k = 1; k < n; ++k) {
            if ((p[i + k] & 0xC0) != 0x80) {
                return false;
            }
        }
        i += n;
    }
    return true;
}

vn_transform make_transform(float x, float y, float z) {
    vn_transform t{};
    t.position = {x, y, z};
    t.rotation = {0.0f, 0.0f, 0.0f, 1.0f};
    t.velocity = {1.0f, 0.5f, 0.0f};
    return t;
}

bool near(float a, float b) { return std::fabs(a - b) <= 1e-4f; }
bool same_position(const vn_transform& a, const vn_transform& b) {
    return near(a.position.x, b.position.x) && near(a.position.y, b.position.y) && near(a.position.z, b.position.z);
}

struct Options {
    uint64_t model = 1;
    uint64_t unknown_model = 0; // 0 = do not test
};

// ---- the frame-callback probe -----------------------------------------------------------------------------------
using Body = void (*)(struct Probe&, const vn_adapter_frame&);
struct Probe {
    const vn_adapter_api* api = nullptr;
    vn_adapter_instance* inst = nullptr;
    const Options* opt = nullptr;
    vn_adapter_caps caps{};
    Body body = nullptr;
    int calls = 0;
    std::vector<uint64_t> frame_indices;
    std::vector<uint64_t> times;
    std::vector<uint32_t> dts;
    uint32_t flags_and = ~0u;
    uint32_t min_struct_size = ~0u;
    uint64_t digest = 0xCBF29CE484222325ull;
    std::vector<vn_adapter_handle> handles;
    uint64_t ticket = 0;       // v1.1 consent prompt under test
    vn_status prompt_status = VN_OK;
    vn_consent_result final_result{};
    vn_status final_status = VN_OK;
    vn_status after_final = VN_OK;
};

void on_frame(void* user, const vn_adapter_frame* f) noexcept {
    auto& p = *static_cast<Probe*>(user);
    ++p.calls;
    p.frame_indices.push_back(f->frame_index);
    p.times.push_back(f->time_us);
    p.dts.push_back(f->dt_us);
    p.flags_and &= f->flags;
    if (f->struct_size < p.min_struct_size) {
        p.min_struct_size = f->struct_size;
    }
    if (p.body != nullptr) {
        p.body(p, *f);
    }
}

void eat(uint64_t& h, const void* data, size_t n) {
    const auto* b = static_cast<const unsigned char*>(data);
    for (size_t i = 0; i < n; ++i) {
        h ^= b[i];
        h *= 0x100000001B3ull;
    }
}

bool has(const vn_adapter_caps& c, vn_capability cap) { return (c.supported & VN_CAP_BIT(cap)) != 0; }

vn_adapter_instance* create(const vn_adapter_api* api, uint64_t seed) {
    vn_adapter_create_info ci{};
    ci.struct_size = sizeof ci;
    ci.host_abi_version = VN_ADAPTER_ABI_VERSION;
    ci.seed = seed;
    vn_adapter_instance* inst = nullptr;
    const vn_status s = api->create(&ci, &inst);
    check_status(s, VN_OK, "create");
    check(inst != nullptr, "create returns an instance");
    return inst;
}

void run(Probe& p, Body body, int frames, uint32_t dt = 16667) {
    p.body = body;
    for (int i = 0; i < frames; ++i) {
        check_status(p.api->step(p.inst, dt), VN_OK, "step");
    }
    p.body = nullptr;
}

// ---- world-function bodies (run inside the safe point) ----------------------------------------------------------
void body_reentrancy(Probe& p, const vn_adapter_frame&) {
    check_status(p.api->step(p.inst, 1), VN_E_STATE, "step inside the callback");
    check_status(p.api->set_frame_callback(p.inst, nullptr, nullptr), VN_E_STATE,
                 "set_frame_callback inside the callback");
}

void body_entities(Probe& p, const vn_adapter_frame&) {
    const vn_entity_kind kinds[] = {VN_ENTITY_KIND_PED, VN_ENTITY_KIND_VEHICLE, VN_ENTITY_KIND_OBJECT};
    const vn_capability caps[] = {VN_CAP_ENTITY_PED, VN_CAP_ENTITY_VEHICLE, VN_CAP_ENTITY_OBJECT};
    for (int k = 0; k < 3; ++k) {
        vn_spawn_desc d{};
        d.struct_size = sizeof d;
        d.kind = kinds[k];
        d.model = p.opt->model;
        d.transform = make_transform(10.0f * static_cast<float>(k + 1), -3.0f, 1.5f);
        d.flags = VN_SPAWN_FLAG_REMOTE;
        vn_adapter_handle h = 77;
        const vn_status s = p.api->entity_spawn(p.inst, &d, &h);
        if (!has(p.caps, caps[k])) {
            check_status(s, VN_E_UNSUPPORTED, "spawn of a kind without its capability");
            check(h == VN_ADAPTER_HANDLE_NONE, "failed spawn clears the out handle");
            continue;
        }
        check_status(s, VN_OK, "spawn of a supported kind");
        check(h != VN_ADAPTER_HANDLE_NONE, "spawned handle is non-zero");
        for (auto old : p.handles) {
            check(old != h, "handles are unique");
        }
        p.handles.push_back(h);
        vn_transform got{};
        if (has(p.caps, VN_CAP_TRANSFORM_READ)) {
            check_status(p.api->entity_get_transform(p.inst, h, &got), VN_OK, "get_transform");
            check(same_position(got, d.transform), "spawn position is kept");
        }
        if (has(p.caps, VN_CAP_TRANSFORM_WRITE)) {
            const vn_transform moved = make_transform(-50.0f, 25.0f, 3.0f);
            check_status(p.api->entity_set_transform(p.inst, h, &moved), VN_OK, "set_transform");
            if (has(p.caps, VN_CAP_TRANSFORM_READ)) {
                check_status(p.api->entity_get_transform(p.inst, h, &got), VN_OK, "get after set");
                check(same_position(got, moved), "set_transform round-trips");
                if (has(p.caps, VN_CAP_VELOCITY)) {
                    check(near(got.velocity.x, moved.velocity.x), "velocity round-trips with VN_CAP_VELOCITY");
                }
            }
            vn_transform bad = moved;
            bad.position.y = std::numeric_limits<float>::quiet_NaN();
            check_status(p.api->entity_set_transform(p.inst, h, &bad), VN_E_INVALID_ARGUMENT,
                         "non-finite set_transform is refused");
            bad = moved;
            bad.rotation.w = std::numeric_limits<float>::infinity();
            check_status(p.api->entity_set_transform(p.inst, h, &bad), VN_E_INVALID_ARGUMENT,
                         "infinite rotation is refused");
        }
        check_status(p.api->entity_despawn(p.inst, h), VN_OK, "despawn");
        check_status(p.api->entity_despawn(p.inst, h), VN_E_NOT_FOUND, "second despawn is NOT_FOUND");
        check_status(p.api->entity_get_transform(p.inst, h, &got), VN_E_NOT_FOUND, "stale handle is NOT_FOUND");
        vn_adapter_handle h2 = 0;
        check_status(p.api->entity_spawn(p.inst, &d, &h2), VN_OK, "respawn");
        check(h2 != h, "a despawned handle is never reused");
        p.handles.push_back(h2);
        check_status(p.api->entity_despawn(p.inst, h2), VN_OK, "despawn respawned");
    }
}

void body_invalid(Probe& p, const vn_adapter_frame&) {
    vn_spawn_desc d{};
    d.struct_size = sizeof d;
    d.kind = VN_ENTITY_KIND_PED;
    d.model = p.opt->model;
    d.transform = make_transform(0, 0, 0);
    vn_adapter_handle h = 0;
    vn_spawn_desc bad = d;
    bad.kind = 0;
    check_status(p.api->entity_spawn(p.inst, &bad, &h), VN_E_INVALID_ARGUMENT, "kind 0 is invalid");
    bad.kind = 99;
    check_status(p.api->entity_spawn(p.inst, &bad, &h), VN_E_INVALID_ARGUMENT, "kind 99 is invalid");
    bad = d;
    bad.model = 0;
    if (has(p.caps, VN_CAP_ENTITY_PED)) {
        check_status(p.api->entity_spawn(p.inst, &bad, &h), VN_E_INVALID_ARGUMENT, "model 0 is invalid");
        if (p.opt->unknown_model != 0) {
            bad.model = p.opt->unknown_model;
            check_status(p.api->entity_spawn(p.inst, &bad, &h), VN_E_NOT_FOUND, "unknown model is NOT_FOUND");
        }
        bad = d;
        bad.transform.position.x = std::numeric_limits<float>::quiet_NaN();
        check_status(p.api->entity_spawn(p.inst, &bad, &h), VN_E_INVALID_ARGUMENT, "NaN spawn is refused");
        bad = d;
        bad.struct_size = 16;
        check_status(p.api->entity_spawn(p.inst, &bad, &h), VN_E_INVALID_ARGUMENT, "short spawn desc is refused");
    }
    check_status(p.api->entity_spawn(p.inst, nullptr, &h), VN_E_INVALID_ARGUMENT, "null desc");
    check_status(p.api->entity_spawn(p.inst, &d, nullptr), VN_E_INVALID_ARGUMENT, "null out handle");
    vn_transform t{};
    check_status(p.api->entity_get_transform(p.inst, VN_ADAPTER_HANDLE_NONE, &t), VN_E_NOT_FOUND, "handle 0");
    check_status(p.api->entity_get_transform(p.inst, 0xDEADBEEFCAFEull, &t), VN_E_NOT_FOUND, "garbage handle");
    check_status(p.api->entity_despawn(p.inst, 0xFFFFFFFFFFFFFFFFull), VN_E_NOT_FOUND, "garbage despawn");
    check_status(p.api->entity_get_transform(p.inst, 1, nullptr), VN_E_INVALID_ARGUMENT, "null out transform");
    check_status(p.api->entity_set_transform(p.inst, 1, nullptr), VN_E_INVALID_ARGUMENT, "null in transform");
}

void body_local_player(Probe& p, const vn_adapter_frame&) {
    vn_adapter_handle h = 0;
    const vn_status s = p.api->get_local_player(p.inst, &h);
    if (!has(p.caps, VN_CAP_LOCAL_PLAYER)) {
        check(s == VN_E_UNSUPPORTED || s == VN_OK, "local player without the capability", s, VN_E_UNSUPPORTED);
        return;
    }
    check_status(s, VN_OK, "get_local_player");
    check(h != VN_ADAPTER_HANDLE_NONE, "local player handle is non-zero");
    vn_transform t{};
    check_status(p.api->entity_get_transform(p.inst, h, &t), VN_OK, "local player transform");
    check_status(p.api->entity_despawn(p.inst, h), VN_E_STATE, "despawning the local player is STATE");
    check_status(p.api->get_local_player(p.inst, nullptr), VN_E_INVALID_ARGUMENT, "null out");
}

void body_natives(Probe& p, const vn_adapter_frame&) {
    vn_value r{};
    const vn_status s = p.api->natives_invoke(p.inst, 0x7FFFFFFFFFFFFFFFull, nullptr, 0, &r);
    if (!has(p.caps, VN_CAP_NATIVES_INVOKE)) {
        check_status(s, VN_E_UNSUPPORTED, "natives without the capability");
        return;
    }
    check_status(s, VN_E_NOT_FOUND, "unknown native id");
    check_status(p.api->natives_invoke(p.inst, 1, nullptr, 0, nullptr), VN_E_INVALID_ARGUMENT, "null result");
}

// ---- v1.1 consent entries (contracts sec. 5.12) --------------------------------------------------------------------
bool has_consent(const vn_adapter_api* api) {
    return VN_ADAPTER_HAS(api, consent_prompt) && VN_ADAPTER_HAS(api, consent_poll) &&
           VN_ADAPTER_HAS(api, consent_indicator);
}

vn_consent_request consent_request(vn_consent_kind kind) {
    vn_consent_request r{};
    r.struct_size = sizeof r;
    r.kind = kind;
    r.world_id = 0x5645;
    r.resource = vn_str{"conformance", 11};
    r.world_name = vn_str{"conformance world", 17};
    return r;
}

void body_consent_prompt(Probe& p, const vn_adapter_frame&) {
    uint64_t t = 0;
    check_status(p.api->consent_prompt(p.inst, nullptr, &t), VN_E_INVALID_ARGUMENT, "consent_prompt: null request");
    vn_consent_request r = consent_request(VN_CONSENT_MICROPHONE);
    check_status(p.api->consent_prompt(p.inst, &r, nullptr), VN_E_INVALID_ARGUMENT, "consent_prompt: null ticket");
    r.struct_size = 8;
    check_status(p.api->consent_prompt(p.inst, &r, &t), VN_E_INVALID_ARGUMENT, "consent_prompt: short request");
    for (const vn_consent_kind bad : {0u, 5u, 0xFFFFFFFFu}) {
        r = consent_request(bad);
        check_status(p.api->consent_prompt(p.inst, &r, &t), VN_E_INVALID_ARGUMENT, "consent_prompt: unknown kind");
    }
    r = consent_request(VN_CONSENT_MICROPHONE);
    r.resource = vn_str{"\xff\xfe", 2};
    check_status(p.api->consent_prompt(p.inst, &r, &t), VN_E_INVALID_ARGUMENT, "consent_prompt: non-UTF-8 name");
    vn_consent_result res{};
    res.struct_size = sizeof res;
    check_status(p.api->consent_poll(p.inst, 0xDEAD0000BEEFull, &res), VN_E_NOT_FOUND, "consent_poll: unknown ticket");
    check_status(p.api->consent_indicator(p.inst, VN_CONSENT_KIND_BIT(VN_CONSENT_MICROPHONE)), VN_OK,
                 "consent_indicator: a known kind");
    check_status(p.api->consent_indicator(p.inst, 1u << 31), VN_E_INVALID_ARGUMENT, "consent_indicator: unknown bit");
    check_status(p.api->consent_indicator(p.inst, 0), VN_OK, "consent_indicator: off");
    r = consent_request(VN_CONSENT_CLIPBOARD);
    p.prompt_status = p.api->consent_prompt(p.inst, &r, &p.ticket);
    if (p.prompt_status != VN_OK) {
        return;
    }
    check(p.ticket != 0, "consent_prompt: non-zero ticket");
    res = vn_consent_result{};
    res.struct_size = sizeof res;
    check_status(p.api->consent_poll(p.inst, p.ticket, &res), VN_OK, "consent_poll right after the prompt");
    check(res.state == VN_CONSENT_PENDING, "a prompt is pending when shown (its input is ignored for 500 ms)",
          res.state, VN_CONSENT_PENDING);
    check(res.decided_after_us == 0, "decided_after_us is 0 while pending", static_cast<long long>(res.decided_after_us));
    check_status(p.api->consent_poll(p.inst, p.ticket, nullptr), VN_E_INVALID_ARGUMENT, "consent_poll: null out");
}

void body_consent_poll(Probe& p, const vn_adapter_frame&) {
    if (p.ticket == 0 || p.final_status != VN_OK || p.final_result.state != VN_CONSENT_PENDING) {
        return;
    }
    vn_consent_result res{};
    res.struct_size = sizeof res;
    p.final_status = p.api->consent_poll(p.inst, p.ticket, &res);
    p.final_result = res;
    if (p.final_status == VN_OK && res.state != VN_CONSENT_PENDING) {
        vn_consent_result again{};
        again.struct_size = sizeof again;
        p.after_final = p.api->consent_poll(p.inst, p.ticket, &again);
    }
}

void test_v1_1(const vn_adapter_api* api, vn_adapter_instance* inst, const vn_adapter_caps& caps) {
    section("v1.1: natives file and consent prompts");
    // A v1.1 table is long enough for every v1.1 field; the entries themselves may be NULL (VN_ADAPTER_HAS).
    if (static_cast<size_t>(api->struct_size) < offsetof(vn_adapter_api, consent_indicator) +
                                                    sizeof(api->consent_indicator)) {
        skip("a v1.0 table (no v1.1 entries)");
        return;
    }
    check(VN_ADAPTER_HAS(api, natives_file) || !has(caps, VN_CAP_NATIVES_INVOKE),
          "an adapter with VN_CAP_NATIVES_INVOKE has a natives file");
    if (api->natives_file != nullptr) {
        vn_str f{};
        const vn_status s = api->natives_file(inst, &f);
        if (has(caps, VN_CAP_NATIVES_INVOKE)) {
            check_status(s, VN_OK, "natives_file with VN_CAP_NATIVES_INVOKE");
            const std::string_view text(f.ptr, f.len);
            check(f.len > 0 && valid_utf8(f), "the natives file is non-empty UTF-8");
            check(text.find("\"natives\"") != std::string_view::npos && text.find("\"format\"") != std::string_view::npos,
                  "the natives file names its format and natives");
            check(text.find("\"class\"") != std::string_view::npos && text.find("\"provenance\"") != std::string_view::npos,
                  "natives carry a safety class and provenance (ADR-0006 sec. 7)");
        } else {
            check_status(s, VN_E_UNSUPPORTED, "natives_file without VN_CAP_NATIVES_INVOKE");
        }
        check_status(api->natives_file(inst, nullptr), VN_E_INVALID_ARGUMENT, "natives_file: null out");
    }
    const bool any = api->consent_prompt != nullptr || api->consent_poll != nullptr || api->consent_indicator != nullptr;
    if (!has_consent(api)) {
        check(!any, "the consent entries are all present or all NULL");
        skip("no consent prompt (consent-gated capabilities are never granted)");
        return;
    }
    vn_consent_request r = consent_request(VN_CONSENT_MICROPHONE);
    uint64_t t = 0;
    vn_consent_result res{};
    res.struct_size = sizeof res;
    check_status(api->consent_prompt(inst, &r, &t), VN_E_NOT_SAFE_POINT, "consent_prompt outside the safe point");
    check_status(api->consent_poll(inst, 1, &res), VN_E_NOT_SAFE_POINT, "consent_poll outside the safe point");
    check_status(api->consent_indicator(inst, 0), VN_E_NOT_SAFE_POINT, "consent_indicator outside the safe point");
    if (!has(caps, VN_CAP_HOST_STEP)) {
        skip("no VN_CAP_HOST_STEP: consent prompts need the game's own loop");
        return;
    }
    Probe p;
    p.api = api;
    p.inst = inst;
    p.caps = caps;
    check_status(api->set_frame_callback(inst, &on_frame, &p), VN_OK, "set_frame_callback");
    run(p, &body_consent_prompt, 1);
    if (p.prompt_status == VN_E_UNSUPPORTED) {
        skip("this instance cannot show a prompt (VN_E_UNSUPPORTED)");
    } else {
        check_status(p.prompt_status, VN_OK, "consent_prompt at the safe point");
        // Poll for up to 130 s of adapter time: a prompt is decided (or still pending, never anything else).
        p.final_result.state = VN_CONSENT_PENDING;
        for (int i = 0; i < 7800 && p.final_status == VN_OK && p.final_result.state == VN_CONSENT_PENDING; ++i) {
            run(p, &body_consent_poll, 1);
        }
        check_status(p.final_status, VN_OK, "consent_poll until decided");
        const vn_consent_state st = p.final_result.state;
        check(st == VN_CONSENT_PENDING || st == VN_CONSENT_GRANTED || st == VN_CONSENT_DENIED, "a known state", st);
        if (st == VN_CONSENT_GRANTED) {
            check(p.final_result.decided_after_us >= 500000, "a grant comes no sooner than 500 ms after the prompt",
                  static_cast<long long>(p.final_result.decided_after_us), 500000);
        }
        if (st != VN_CONSENT_PENDING) {
            check_status(p.after_final, VN_E_NOT_FOUND, "a final answer forgets the ticket");
        }
    }
    check_status(api->set_frame_callback(inst, nullptr, nullptr), VN_OK, "remove the callback");
}

void body_digest(Probe& p, const vn_adapter_frame& f) {
    eat(p.digest, &f.frame_index, sizeof f.frame_index);
    eat(p.digest, &f.time_us, sizeof f.time_us);
    if (p.handles.empty()) {
        for (int i = 0; i < 3; ++i) {
            vn_spawn_desc d{};
            d.struct_size = sizeof d;
            d.kind = has(p.caps, VN_CAP_ENTITY_PED) ? VN_ENTITY_KIND_PED : VN_ENTITY_KIND_VEHICLE;
            d.model = p.opt->model;
            d.transform = make_transform(static_cast<float>(i), 2.0f, 0.0f);
            vn_adapter_handle h = 0;
            if (p.api->entity_spawn(p.inst, &d, &h) == VN_OK) {
                p.handles.push_back(h);
            }
        }
    }
    vn_adapter_handle lp = 0;
    if (has(p.caps, VN_CAP_LOCAL_PLAYER) && p.api->get_local_player(p.inst, &lp) == VN_OK) {
        vn_transform t{};
        if (p.api->entity_get_transform(p.inst, lp, &t) == VN_OK) {
            eat(p.digest, &t, sizeof t);
        }
    }
    for (auto h : p.handles) {
        eat(p.digest, &h, sizeof h);
        vn_transform t{};
        if (p.api->entity_get_transform(p.inst, h, &t) == VN_OK) {
            eat(p.digest, &t, sizeof t);
        }
    }
}

// ---- top-level sections -----------------------------------------------------------------------------------------
const vn_adapter_api* test_query(vn_adapter_query_fn query) {
    section("query and versioning");
    const vn_adapter_api* api = reinterpret_cast<const vn_adapter_api*>(1);
    check_status(query((VN_ADAPTER_ABI_MAJOR + 1u) << 16, &api), VN_E_VERSION, "other major is refused");
    check(api == nullptr, "refused query writes NULL");
    check_status(query(VN_ADAPTER_ABI_VERSION, nullptr), VN_E_INVALID_ARGUMENT, "null out");
    check_status(query(VN_ADAPTER_ABI_VERSION | 0xFFu, &api), VN_OK, "any minor of our major is accepted");
    if (api == nullptr) {
        return nullptr;
    }
    check(api->struct_size >= sizeof(vn_adapter_api), "table is at least v1.0 size", api->struct_size,
          sizeof(vn_adapter_api));
    check(VN_ADAPTER_ABI_MAJOR_OF(api->abi_version) == VN_ADAPTER_ABI_MAJOR, "table major");
    const bool all = VN_ADAPTER_HAS(api, get_info) && VN_ADAPTER_HAS(api, create) && VN_ADAPTER_HAS(api, destroy) &&
                     VN_ADAPTER_HAS(api, get_capabilities) && VN_ADAPTER_HAS(api, get_capability_info) &&
                     VN_ADAPTER_HAS(api, set_frame_callback) && VN_ADAPTER_HAS(api, step) &&
                     VN_ADAPTER_HAS(api, entity_spawn) && VN_ADAPTER_HAS(api, entity_despawn) &&
                     VN_ADAPTER_HAS(api, entity_get_transform) && VN_ADAPTER_HAS(api, entity_set_transform) &&
                     VN_ADAPTER_HAS(api, get_local_player) && VN_ADAPTER_HAS(api, natives_invoke);
    check(all, "every v1.0 entry point is present");
    return all ? api : nullptr;
}

void test_info(const vn_adapter_api* api) {
    section("get_info and struct_size rules");
    vn_adapter_info info{};
    info.struct_size = 8;
    check_status(api->get_info(&info), VN_E_INVALID_ARGUMENT, "output below the v1.0 size is refused");
    check_status(api->get_info(nullptr), VN_E_INVALID_ARGUMENT, "null out");
    struct Bigger {
        vn_adapter_info info;
        uint64_t sentinel;
    } big{};
    big.info.struct_size = sizeof big;
    big.sentinel = 0xA5A5A5A5A5A5A5A5ull;
    check_status(api->get_info(&big.info), VN_OK, "larger (future-minor) output struct");
    check(big.info.struct_size == sizeof(vn_adapter_info), "callee reports the size it wrote", big.info.struct_size,
          sizeof(vn_adapter_info));
    check(big.sentinel == 0xA5A5A5A5A5A5A5A5ull, "callee writes no more than its own size");
    check(big.info.id.len > 0 && valid_utf8(big.info.id), "id is non-empty UTF-8");
    check(valid_utf8(big.info.version) && valid_utf8(big.info.game_build), "version strings are UTF-8");
    check(VN_ADAPTER_ABI_MAJOR_OF(big.info.abi_version) == VN_ADAPTER_ABI_MAJOR, "info major");
    std::printf("adapter: %.*s %.*s\n", static_cast<int>(big.info.id.len), big.info.id.ptr,
                static_cast<int>(big.info.version.len), big.info.version.ptr);
}

void test_create(const vn_adapter_api* api) {
    section("create and destroy");
    vn_adapter_instance* inst = reinterpret_cast<vn_adapter_instance*>(1);
    check_status(api->create(nullptr, &inst), VN_E_INVALID_ARGUMENT, "null info");
    vn_adapter_create_info ci{};
    ci.struct_size = 16;
    ci.host_abi_version = VN_ADAPTER_ABI_VERSION;
    check_status(api->create(&ci, &inst), VN_E_INVALID_ARGUMENT, "short info");
    check(inst == nullptr, "failed create writes NULL");
    ci.struct_size = sizeof ci;
    ci.host_abi_version = (VN_ADAPTER_ABI_MAJOR + 1u) << 16;
    check_status(api->create(&ci, &inst), VN_E_VERSION, "other host major");
    ci.host_abi_version = VN_ADAPTER_ABI_VERSION;
    check_status(api->create(&ci, nullptr), VN_E_INVALID_ARGUMENT, "null out");
    inst = create(api, 1);
    api->destroy(inst);
    api->destroy(nullptr); // no-op
}

vn_adapter_caps test_caps(const vn_adapter_api* api, vn_adapter_instance* inst) {
    section("capabilities and provenance");
    vn_adapter_caps caps{};
    caps.struct_size = sizeof caps;
    check_status(api->get_capabilities(inst, &caps), VN_OK, "get_capabilities");
    check((caps.confirmed & ~caps.supported) == 0, "confirmed is a subset of supported");
    const uint64_t v1 = (uint64_t{1} << VN_CAP_COUNT_V1) - 1;
    check((caps.supported & ~v1) == 0, "no reserved bits set");
    check(has(caps, VN_CAP_TRANSFORM_WRITE), "TRANSFORM_WRITE (the core requires it)");
    for (vn_capability cap = 0; cap < VN_CAP_COUNT_V1 + 2; ++cap) {
        vn_adapter_cap_info ci{};
        ci.struct_size = sizeof ci;
        check_status(api->get_capability_info(inst, cap, &ci), VN_OK, "get_capability_info");
        const uint64_t bit = VN_CAP_BIT(cap);
        const vn_provenance want = (caps.confirmed & bit) != 0   ? VN_PROVENANCE_CONFIRMED
                                   : (caps.supported & bit) != 0 ? VN_PROVENANCE_ASSUMED
                                                                 : VN_PROVENANCE_UNKNOWN;
        check(ci.provenance == want, "provenance matches the masks", ci.provenance, want);
        check(valid_utf8(ci.source), "source is UTF-8");
        if (want != VN_PROVENANCE_UNKNOWN) {
            check(ci.source.len > 0, "offered capabilities cite a source");
        }
        if (want == VN_PROVENANCE_ASSUMED) {
            std::printf("note: capability %u is [ASSUMED]: %.*s\n", cap, static_cast<int>(ci.source.len),
                        ci.source.ptr);
        }
    }
    check_status(api->get_capabilities(inst, nullptr), VN_E_INVALID_ARGUMENT, "null out");
    vn_adapter_caps small{};
    small.struct_size = 4;
    check_status(api->get_capabilities(inst, &small), VN_E_INVALID_ARGUMENT, "short out");
    return caps;
}

void test_safe_point(const vn_adapter_api* api, vn_adapter_instance* inst) {
    section("world functions outside the safe point");
    vn_spawn_desc d{};
    d.struct_size = sizeof d;
    d.kind = VN_ENTITY_KIND_PED;
    d.model = 1;
    d.transform = make_transform(0, 0, 0);
    vn_adapter_handle h = 0;
    vn_transform t{};
    vn_value r{};
    check_status(api->entity_spawn(inst, &d, &h), VN_E_NOT_SAFE_POINT, "spawn");
    check_status(api->entity_despawn(inst, 1), VN_E_NOT_SAFE_POINT, "despawn");
    check_status(api->entity_get_transform(inst, 1, &t), VN_E_NOT_SAFE_POINT, "get_transform");
    check_status(api->entity_set_transform(inst, 1, &t), VN_E_NOT_SAFE_POINT, "set_transform");
    check_status(api->get_local_player(inst, &h), VN_E_NOT_SAFE_POINT, "get_local_player");
    check_status(api->natives_invoke(inst, 1, nullptr, 0, &r), VN_E_NOT_SAFE_POINT, "natives_invoke");
}

void test_threads(const vn_adapter_api* api, vn_adapter_instance* inst) {
    section("game-thread enforcement");
    vn_status step_s = VN_OK;
    vn_status caps_s = VN_OK;
    vn_status cb_s = VN_OK;
    std::thread other([&] {
        step_s = api->step(inst, 1);
        vn_adapter_caps c{};
        c.struct_size = sizeof c;
        caps_s = api->get_capabilities(inst, &c);
        cb_s = api->set_frame_callback(inst, nullptr, nullptr);
    });
    other.join();
    check_status(step_s, VN_E_WRONG_THREAD, "step from another thread");
    check_status(caps_s, VN_E_WRONG_THREAD, "get_capabilities from another thread");
    check_status(cb_s, VN_E_WRONG_THREAD, "set_frame_callback from another thread");
}

void test_frames(const vn_adapter_api* api, vn_adapter_instance* inst, const vn_adapter_caps& caps,
                 const Options& opt) {
    section("frames, re-entrancy and world functions at the safe point");
    if (!has(caps, VN_CAP_HOST_STEP)) {
        check_status(api->step(inst, 1), VN_E_UNSUPPORTED, "step without HOST_STEP");
        skip("no VN_CAP_HOST_STEP: frame tests need the game's own loop");
        return;
    }
    Probe p;
    p.api = api;
    p.inst = inst;
    p.opt = &opt;
    p.caps = caps;
    check_status(api->set_frame_callback(inst, &on_frame, &p), VN_OK, "set_frame_callback");
    run(p, nullptr, 3, 10000);
    check(p.calls == 3, "one callback per step", p.calls, 3);
    bool monotonic = true;
    for (size_t i = 1; i < p.frame_indices.size(); ++i) {
        monotonic = monotonic && p.frame_indices[i] == p.frame_indices[i - 1] + 1 &&
                    p.times[i] == p.times[i - 1] + 10000 && p.dts[i] == 10000;
    }
    check(monotonic, "frame_index +1, time_us +dt, dt_us = dt");
    check(!p.frame_indices.empty() && p.frame_indices[0] == 0, "first frame_index is 0");
    check((p.flags_and & VN_FRAME_FLAG_WORLD_READY) != 0, "WORLD_READY on host-stepped frames");
    check(p.min_struct_size >= sizeof(vn_adapter_frame), "frame struct_size >= v1.0");
    run(p, &body_reentrancy, 1);
    run(p, &body_entities, 1);
    run(p, &body_invalid, 1);
    run(p, &body_local_player, 1);
    run(p, &body_natives, 1);
    const int before = p.calls;
    check_status(api->set_frame_callback(inst, nullptr, nullptr), VN_OK, "remove the callback");
    check_status(api->step(inst, 1000), VN_OK, "step without a callback");
    check(p.calls == before, "no callback after removal", p.calls, before);
}

uint64_t determinism_run(const vn_adapter_api* api, const Options& opt) {
    vn_adapter_instance* inst = create(api, 0xC0FFEE);
    Probe p;
    p.api = api;
    p.inst = inst;
    p.opt = &opt;
    p.caps.struct_size = sizeof p.caps;
    api->get_capabilities(inst, &p.caps);
    api->set_frame_callback(inst, &on_frame, &p);
    run(p, &body_digest, 30);
    api->set_frame_callback(inst, nullptr, nullptr);
    api->destroy(inst);
    return p.digest;
}

void test_determinism(const vn_adapter_api* api, const vn_adapter_caps& caps, const Options& opt) {
    section("determinism");
    if (!has(caps, VN_CAP_DETERMINISTIC) || !has(caps, VN_CAP_HOST_STEP)) {
        skip("no VN_CAP_DETERMINISTIC + VN_CAP_HOST_STEP");
        return;
    }
    const uint64_t a = determinism_run(api, opt);
    const uint64_t b = determinism_run(api, opt);
    check(a == b, "same seed and calls give the same world");
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <adapter library> [--model <id>] [--unknown-model <id>]\n", argv[0]);
        return 2;
    }
    Options opt;
    for (int i = 2; i + 1 < argc; i += 2) {
        const std::string_view flag = argv[i];
        const unsigned long long v = std::strtoull(argv[i + 1], nullptr, 0);
        if (flag == "--model") {
            opt.model = v;
        } else if (flag == "--unknown-model") {
            opt.unknown_model = v;
        } else {
            std::fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    Library lib(argv[1]);
    if (!lib.ok()) {
        std::fprintf(stderr, "cannot load %s: %s\n", argv[1], Library::error().c_str());
        return 2;
    }
    vn_adapter_query_fn query = lib.query();
    if (query == nullptr) {
        std::fprintf(stderr, "%s does not export %s\n", argv[1], VN_ADAPTER_QUERY_SYMBOL);
        return 2;
    }
    const vn_adapter_api* api = test_query(query);
    if (api != nullptr) {
        test_info(api);
        test_create(api);
        vn_adapter_instance* inst = create(api, 42);
        if (inst != nullptr) {
            const vn_adapter_caps caps = test_caps(api, inst);
            test_safe_point(api, inst);
            test_threads(api, inst);
            test_frames(api, inst, caps, opt);
            test_v1_1(api, inst, caps);
            api->destroy(inst);
            test_determinism(api, caps, opt);
        }
    }
    std::printf("conformance %s: %d checks, %d failed, %d skipped\n", argv[1], g_checks, g_failures, g_skips);
    return g_failures == 0 ? 0 : 1;
}
