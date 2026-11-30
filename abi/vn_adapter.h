// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn_adapter.h: the ViNetwork Game Adapter ABI, v1.1 (ADR-0005; ADR-0001 rev 4 sec. 3; contracts rev 3 sec. 4.2 item 1).
// v1.1 (additive, ADR-0005 sec. 2): natives_file (ADR-0005 sec. 9, ADR-0006 sec. 7) and the consent prompt entries
// consent_prompt / consent_poll / consent_indicator (contracts sec. 5.12); vn_consent_request, vn_consent_result.
//
// Hand-written, C11 and C++23 clean. Game-agnostic: no game facts live here (D1). An adapter is a shared library
// exporting exactly one symbol, vn_adapter_query, which hands out a static, immutable function table.
//
// Rules in one place (details and rationale: instruction/adr/0005-game-adapter-abi.md):
//   * Versioning (sec. 2): VN_ADAPTER_ABI_VERSION = major << 16 | minor. Majors must match. Minors only append table
//     entries and struct fields; check VN_ADAPTER_HAS(api, fn) before calling an entry added after v1.0.
//   * Every extensible struct starts with uint32_t struct_size. Inputs below the struct's first size (v1.0, or the
//     minor that introduced it) are refused; outputs are written up to the caller's struct_size. Value types
//     (vn_str, vn_vec3, vn_quat, vn_transform, vn_value) are frozen per major.
//   * Threading (sec. 6): one instance, one game thread (the thread running the frame callback; for host-stepped adapters
//     the thread that called create). World functions are legal only inside the frame callback (the safe point).
//   * Ownership (sec. 10): the adapter frees what it allocates; borrowed pointers live for the call; info and capability
//     strings are static until the library is unloaded.
//   * Faults (sec. 11): nothing unwinds across this ABI. C++ adapters are noexcept (enforced by the noexcept
//     function-pointer types below); Rust adapters catch panics and return VN_E_PANIC, after which the instance is
//     FAULTED and accepts only destroy.
#ifndef VN_ADAPTER_H
#define VN_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

#define VN_ADAPTER_ABI_MAJOR 1u
#define VN_ADAPTER_ABI_MINOR 1u
#define VN_ADAPTER_ABI_VERSION ((VN_ADAPTER_ABI_MAJOR << 16) | VN_ADAPTER_ABI_MINOR)
#define VN_ADAPTER_ABI_MAJOR_OF(v) ((uint32_t)(v) >> 16)
#define VN_ADAPTER_QUERY_SYMBOL "vn_adapter_query"

#if defined(_WIN32)
#define VN_ADAPTER_EXPORT __declspec(dllexport)
#else
#define VN_ADAPTER_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
#define VN_ADAPTER_NOEXCEPT noexcept
extern "C" {
#else
#define VN_ADAPTER_NOEXCEPT
#endif

// ---------------------------------------------------------------------------------------------------------------
// Status codes: the shared vn_status space of both client ABIs (ADR-0005 sec. 4). 0 is success, errors are negative.
// ---------------------------------------------------------------------------------------------------------------
typedef int32_t vn_status;

#define VN_OK 0
#define VN_E_INVALID_ARGUMENT (-1) // null pointer, short struct_size, out of range, non-finite float
#define VN_E_UNSUPPORTED (-2)      // capability not offered
#define VN_E_VERSION (-3)          // ABI major mismatch
#define VN_E_STATE (-4)            // wrong lifecycle state or forbidden re-entrancy
#define VN_E_NOT_SAFE_POINT (-5)   // world function called outside the frame callback
#define VN_E_WRONG_THREAD (-6)     // called from a thread other than the instance's game thread
#define VN_E_NOT_FOUND (-7)        // unknown or stale handle, unknown model or native
#define VN_E_LIMIT (-8)            // capacity exhausted or buffer too small
#define VN_E_PANIC (-9)            // a panic or exception was caught at the boundary; the component is now FAULTED
#define VN_E_FAULTED (-10)         // the component faulted earlier; only destroy is legal
#define VN_E_IO (-11)              // I/O or network failure
#define VN_E_INTERNAL (-12)        // anything else (also: treat unknown negative codes as this)

// ---------------------------------------------------------------------------------------------------------------
// Frozen value types (no struct_size; change only with a major).
// ---------------------------------------------------------------------------------------------------------------

// UTF-8 bytes, not NUL-terminated. ptr may be NULL only when len == 0.
typedef struct vn_str {
    const char* ptr;
    size_t len;
} vn_str;

// Metres or metres per second; right-handed, +x east, +y north, +z up (ADR-0005 sec. 3).
typedef struct vn_vec3 {
    float x;
    float y;
    float z;
} vn_vec3;

// Unit quaternion.
typedef struct vn_quat {
    float x;
    float y;
    float z;
    float w;
} vn_quat;

typedef struct vn_transform {
    vn_vec3 position;
    vn_quat rotation;
    vn_vec3 velocity;
} vn_transform;

// Adapter-issued entity handle; 0 = none. Unique for the instance's lifetime, never sent over the network.
typedef uint64_t vn_adapter_handle;
#define VN_ADAPTER_HANDLE_NONE ((vn_adapter_handle)0)

// Opaque adapter instance.
typedef struct vn_adapter_instance vn_adapter_instance;

// ---------------------------------------------------------------------------------------------------------------
// Enumerations (uint32_t constants).
// ---------------------------------------------------------------------------------------------------------------
typedef uint32_t vn_entity_kind;
#define VN_ENTITY_KIND_PED 1u
#define VN_ENTITY_KIND_VEHICLE 2u
#define VN_ENTITY_KIND_OBJECT 3u

// Spawn flags.
#define VN_SPAWN_FLAG_REMOTE 0x1u // network-driven: no local AI or integration where the adapter can stop it

// Frame flags.
#define VN_FRAME_FLAG_WORLD_READY 0x1u // world functions will succeed in this callback
#define VN_FRAME_FLAG_SHUTDOWN 0x2u    // the game is exiting: disconnect, remove the callback, destroy

// Log levels.
#define VN_LOG_ERROR 1u
#define VN_LOG_WARN 2u
#define VN_LOG_INFO 3u
#define VN_LOG_DEBUG 4u

// Capability bits (ADR-0005 sec. 8). Bit i of vn_adapter_caps.supported / .confirmed.
typedef uint32_t vn_capability;
#define VN_CAP_ENTITY_PED 0u
#define VN_CAP_ENTITY_VEHICLE 1u
#define VN_CAP_ENTITY_OBJECT 2u
#define VN_CAP_TRANSFORM_READ 3u
#define VN_CAP_TRANSFORM_WRITE 4u
#define VN_CAP_VELOCITY 5u
#define VN_CAP_LOCAL_PLAYER 6u
#define VN_CAP_HOST_STEP 7u
#define VN_CAP_DETERMINISTIC 8u
#define VN_CAP_NATIVES_INVOKE 9u
#define VN_CAP_PAIRWISE_NO_COLLISION 10u      // reserved name, no entry point in v1.0 (L7, Q-027)
#define VN_CAP_SCREEN_FADE 11u                // reserved name, no entry point in v1.0 (Q-027)
#define VN_CAP_GROUND_HEIGHT 12u              // reserved name, no entry point in v1.0 (Q-027)
#define VN_CAP_AMBIENT_DENSITY_CONTROL 13u    // reserved name (ADR-0003 sec. D10)
#define VN_CAP_LOCAL_ENTITY_SUPPRESSION 14u   // reserved name (ADR-0003 sec. D10)
#define VN_CAP_DETERMINISTIC_SEEDED_POPULATION 15u // reserved name (ADR-0003 sec. D10)
#define VN_CAP_COUNT_V1 16u                   // bits >= this are reserved and never set in v1.0
#define VN_CAP_BIT(cap) ((uint64_t)1 << (cap))

typedef uint32_t vn_provenance;
#define VN_PROVENANCE_UNKNOWN 0u   // not offered, or behaviour unknown
#define VN_PROVENANCE_ASSUMED 1u   // offered; behaviour inferred, not verified
#define VN_PROVENANCE_CONFIRMED 2u // offered; behaviour verified (source cited)

// Tagged POD for the natives placeholder (ADR-0005 sec. 9).
typedef uint32_t vn_value_type;
#define VN_VALUE_NONE 0u
#define VN_VALUE_BOOL 1u   // bits: 0 or 1
#define VN_VALUE_I64 2u    // bits: two's complement
#define VN_VALUE_F64 3u    // bits: IEEE-754 binary64
#define VN_VALUE_VEC3 4u   // vec3
#define VN_VALUE_STR 5u    // str
#define VN_VALUE_HANDLE 6u // bits: vn_adapter_handle

typedef struct vn_value {
    vn_value_type type;
    uint32_t reserved; // 0
    uint64_t bits;
    vn_vec3 vec3;
    vn_str str;
} vn_value;

// Consent-gated client capabilities (contracts sec. 5.12, ADR-0004 sec. h; v1.1). Numbering [INVENTED].
typedef uint32_t vn_consent_kind;
#define VN_CONSENT_MICROPHONE 1u
#define VN_CONSENT_CLIPBOARD 2u
#define VN_CONSENT_OPEN_URL 3u
#define VN_CONSENT_SCREEN_CAPTURE 4u
#define VN_CONSENT_KIND_BIT(kind) ((uint32_t)1 << (kind)) // for consent_indicator's active_mask

// State of a consent prompt (consent_poll; v1.1).
typedef uint32_t vn_consent_state;
#define VN_CONSENT_PENDING 0u // the prompt is up; poll again on a later frame
#define VN_CONSENT_GRANTED 1u // the player deliberately confirmed
#define VN_CONSENT_DENIED 2u  // refused, dismissed, timed out or could not be shown (fail closed)

// ---------------------------------------------------------------------------------------------------------------
// Extensible structs (first field struct_size).
// ---------------------------------------------------------------------------------------------------------------
typedef struct vn_adapter_frame {
    uint32_t struct_size;
    uint32_t flags; // VN_FRAME_FLAG_*
    uint64_t frame_index; // monotonic from 0 per instance
    uint64_t time_us;     // adapter monotonic clock at the safe point
    uint32_t dt_us;       // since the previous frame (0 on the first)
    uint32_t reserved;    // 0
} vn_adapter_frame;

typedef struct vn_adapter_info {
    uint32_t struct_size;
    uint32_t abi_version; // the adapter's VN_ADAPTER_ABI_VERSION
    vn_str id;            // stable adapter id, e.g. "mock"; static
    vn_str version;       // adapter semver; static
    vn_str game_build;    // build of the game the adapter targets, "" if none; static
} vn_adapter_info;

typedef struct vn_adapter_caps {
    uint32_t struct_size;
    uint32_t reserved;  // 0
    uint64_t supported; // VN_CAP_BIT(cap) set: offered
    uint64_t confirmed; // subset of supported: [CONFIRMED]; supported & ~confirmed is [ASSUMED]
} vn_adapter_caps;

typedef struct vn_adapter_cap_info {
    uint32_t struct_size;
    vn_provenance provenance;
    vn_str source; // citation, data-file path or "synthetic"; static
} vn_adapter_cap_info;

typedef void (*vn_adapter_log_fn)(void* user, uint32_t level, vn_str message) VN_ADAPTER_NOEXCEPT;

typedef struct vn_adapter_create_info {
    uint32_t struct_size;
    uint32_t host_abi_version; // the host's VN_ADAPTER_ABI_VERSION
    uint64_t seed;             // used by deterministic adapters, ignored by others
    vn_str config;             // adapter-specific "key=value;key=value" text; borrowed for the call
    vn_adapter_log_fn log;     // optional
    void* log_user;
} vn_adapter_create_info;

typedef struct vn_spawn_desc {
    uint32_t struct_size;
    vn_entity_kind kind;
    uint64_t model; // opaque id from the adapter's data files
    vn_transform transform;
    uint32_t flags;    // VN_SPAWN_FLAG_*
    uint32_t reserved; // 0
} vn_spawn_desc;

// A consent prompt (v1.1; contracts sec. 5.12). The adapter shows a topmost prompt naming the world, the resource and
// the capability; it ignores input for its first 500 ms, needs a deliberate confirm (not a default button), dims
// script UI while it is up and never lets script code draw over it. Strings are borrowed for the call.
typedef struct vn_consent_request {
    uint32_t struct_size;
    vn_consent_kind kind; // VN_CONSENT_*
    uint64_t world_id;    // the world asking (consent is per world, resource and capability)
    vn_str resource;      // resource name
    vn_str world_name;    // display name of the world; may be empty
} vn_consent_request;

typedef struct vn_consent_result {
    uint32_t struct_size;
    vn_consent_state state;    // VN_CONSENT_*
    uint64_t decided_after_us; // time from the prompt becoming visible to the decision (0 while PENDING)
} vn_consent_result;

// Called by the adapter once per frame at its safe point, on the game thread. Must not unwind.
typedef void (*vn_adapter_frame_fn)(void* user, const vn_adapter_frame* frame) VN_ADAPTER_NOEXCEPT;

// ---------------------------------------------------------------------------------------------------------------
// The function table (ADR-0005 sec. 5-sec. 9). Append-only within a major.
// ---------------------------------------------------------------------------------------------------------------
typedef struct vn_adapter_api {
    uint32_t struct_size; // sizeof(vn_adapter_api) of the adapter's minor
    uint32_t abi_version; // VN_ADAPTER_ABI_VERSION of the adapter

    // Instance-free; any thread.
    vn_status (*get_info)(vn_adapter_info* out) VN_ADAPTER_NOEXCEPT;

    // Lifecycle (game thread; never inside the frame callback).
    vn_status (*create)(const vn_adapter_create_info* info, vn_adapter_instance** out) VN_ADAPTER_NOEXCEPT;
    void (*destroy)(vn_adapter_instance* inst) VN_ADAPTER_NOEXCEPT; // NULL: no-op

    // Capabilities (game thread; any state).
    vn_status (*get_capabilities)(const vn_adapter_instance* inst, vn_adapter_caps* out) VN_ADAPTER_NOEXCEPT;
    vn_status (*get_capability_info)(const vn_adapter_instance* inst, vn_capability cap,
                                     vn_adapter_cap_info* out) VN_ADAPTER_NOEXCEPT;

    // Frames. fn == NULL removes the callback. step needs VN_CAP_HOST_STEP; neither may run inside the callback.
    vn_status (*set_frame_callback)(vn_adapter_instance* inst, vn_adapter_frame_fn fn, void* user) VN_ADAPTER_NOEXCEPT;
    vn_status (*step)(vn_adapter_instance* inst, uint32_t dt_us) VN_ADAPTER_NOEXCEPT;

    // World functions: only inside the frame callback (else VN_E_NOT_SAFE_POINT).
    vn_status (*entity_spawn)(vn_adapter_instance* inst, const vn_spawn_desc* desc,
                              vn_adapter_handle* out) VN_ADAPTER_NOEXCEPT;
    vn_status (*entity_despawn)(vn_adapter_instance* inst, vn_adapter_handle handle) VN_ADAPTER_NOEXCEPT;
    vn_status (*entity_get_transform)(vn_adapter_instance* inst, vn_adapter_handle handle,
                                      vn_transform* out) VN_ADAPTER_NOEXCEPT;
    vn_status (*entity_set_transform)(vn_adapter_instance* inst, vn_adapter_handle handle,
                                      const vn_transform* transform) VN_ADAPTER_NOEXCEPT;
    vn_status (*get_local_player)(vn_adapter_instance* inst, vn_adapter_handle* out) VN_ADAPTER_NOEXCEPT;

    // Natives placeholder (ADR-0005 sec. 9; TODO(M2) ADR-0006 sec. 7). Needs VN_CAP_NATIVES_INVOKE.
    vn_status (*natives_invoke)(vn_adapter_instance* inst, uint64_t native_id, const vn_value* args,
                                uint32_t arg_count, vn_value* result) VN_ADAPTER_NOEXCEPT;

    // ---- v1.1 (check VN_ADAPTER_HAS before calling) ----

    // The adapter's natives file (ADR-0006 sec. 7): UTF-8 JSON naming every native with its id, typed parameters,
    // thread, safety class and provenance. Static until unload. Any state; needs VN_CAP_NATIVES_INVOKE.
    vn_status (*natives_file)(const vn_adapter_instance* inst, vn_str* out) VN_ADAPTER_NOEXCEPT;

    // Consent prompts (contracts sec. 5.12). World functions (inside the frame callback), never blocking:
    // consent_prompt shows one prompt and writes a non-zero ticket; consent_poll reports its state and forgets the
    // ticket once it is final (VN_E_NOT_FOUND afterwards); consent_indicator shows which consent kinds are in use
    // right now (mask of VN_CONSENT_KIND_BIT, 0 hides the indicator). An adapter that cannot show a prompt leaves
    // these NULL, and the core then never grants a consent-gated capability.
    vn_status (*consent_prompt)(vn_adapter_instance* inst, const vn_consent_request* req,
                                uint64_t* out_ticket) VN_ADAPTER_NOEXCEPT;
    vn_status (*consent_poll)(vn_adapter_instance* inst, uint64_t ticket, vn_consent_result* out) VN_ADAPTER_NOEXCEPT;
    vn_status (*consent_indicator)(vn_adapter_instance* inst, uint32_t active_mask) VN_ADAPTER_NOEXCEPT;
} vn_adapter_api;

// True if the table has the entry point `field` (added in this or an earlier minor).
#define VN_ADAPTER_HAS(api, field)                                                                                  \
    ((api) != NULL && (size_t)(api)->struct_size >= offsetof(vn_adapter_api, field) + sizeof((api)->field) &&   \
     (api)->field != NULL)

// The one exported symbol. Writes a static table and returns VN_OK, or writes NULL and returns VN_E_VERSION when
// VN_ADAPTER_ABI_MAJOR_OF(host_abi_version) differs from the adapter's major.
typedef vn_status (*vn_adapter_query_fn)(uint32_t host_abi_version, const vn_adapter_api** out) VN_ADAPTER_NOEXCEPT;

#ifdef VN_ADAPTER_IMPLEMENTATION
VN_ADAPTER_EXPORT vn_status vn_adapter_query(uint32_t host_abi_version, const vn_adapter_api** out) VN_ADAPTER_NOEXCEPT;
#endif

#ifdef __cplusplus
} // extern "C"
#endif

#endif // VN_ADAPTER_H
