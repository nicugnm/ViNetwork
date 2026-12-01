// SPDX-License-Identifier: MIT OR Apache-2.0
//
// C11 layout pins for abi/vn_adapter.h and abi/vn_client_core.h (ADR-0001 rev 4 sec. 3 "CI layout tests with
// offsetof and Rust const asserts"). The same numbers are asserted in Rust: abi/rust/vn_adapter.rs and
// client/core/vn-client-core/src/ffi.rs. Both headers must also compile together as C11 (this file) and C++23
// (layout.cpp).
#include <stddef.h>

#include "vn_adapter.h"
#include "vn_client_core.h"

#if UINTPTR_MAX == 0xFFFFFFFFFFFFFFFFu
_Static_assert(sizeof(vn_str) == 16, "vn_str");
_Static_assert(sizeof(vn_vec3) == 12, "vn_vec3");
_Static_assert(sizeof(vn_quat) == 16, "vn_quat");
_Static_assert(sizeof(vn_transform) == 40, "vn_transform");
_Static_assert(offsetof(vn_transform, rotation) == 12, "vn_transform.rotation");
_Static_assert(offsetof(vn_transform, velocity) == 28, "vn_transform.velocity");
_Static_assert(sizeof(vn_value) == 48, "vn_value");
_Static_assert(offsetof(vn_value, bits) == 8, "vn_value.bits");
_Static_assert(offsetof(vn_value, vec3) == 16, "vn_value.vec3");
_Static_assert(offsetof(vn_value, str) == 32, "vn_value.str");
_Static_assert(sizeof(vn_adapter_frame) == 32, "vn_adapter_frame");
_Static_assert(offsetof(vn_adapter_frame, frame_index) == 8, "frame.frame_index");
_Static_assert(offsetof(vn_adapter_frame, time_us) == 16, "frame.time_us");
_Static_assert(offsetof(vn_adapter_frame, dt_us) == 24, "frame.dt_us");
_Static_assert(sizeof(vn_adapter_info) == 56, "vn_adapter_info");
_Static_assert(offsetof(vn_adapter_info, id) == 8, "info.id");
_Static_assert(offsetof(vn_adapter_info, version) == 24, "info.version");
_Static_assert(offsetof(vn_adapter_info, game_build) == 40, "info.game_build");
_Static_assert(sizeof(vn_adapter_caps) == 24, "vn_adapter_caps");
_Static_assert(offsetof(vn_adapter_caps, supported) == 8, "caps.supported");
_Static_assert(offsetof(vn_adapter_caps, confirmed) == 16, "caps.confirmed");
_Static_assert(sizeof(vn_adapter_cap_info) == 24, "vn_adapter_cap_info");
_Static_assert(offsetof(vn_adapter_cap_info, source) == 8, "cap_info.source");
_Static_assert(sizeof(vn_adapter_create_info) == 48, "vn_adapter_create_info");
_Static_assert(offsetof(vn_adapter_create_info, seed) == 8, "create_info.seed");
_Static_assert(offsetof(vn_adapter_create_info, config) == 16, "create_info.config");
_Static_assert(offsetof(vn_adapter_create_info, log) == 32, "create_info.log");
_Static_assert(offsetof(vn_adapter_create_info, log_user) == 40, "create_info.log_user");
_Static_assert(sizeof(vn_spawn_desc) == 64, "vn_spawn_desc");
_Static_assert(offsetof(vn_spawn_desc, model) == 8, "spawn_desc.model");
_Static_assert(offsetof(vn_spawn_desc, transform) == 16, "spawn_desc.transform");
_Static_assert(offsetof(vn_spawn_desc, flags) == 56, "spawn_desc.flags");
_Static_assert(sizeof(vn_adapter_api) == 144, "vn_adapter_api (v1.1)");
_Static_assert(offsetof(vn_adapter_api, get_info) == 8, "api.get_info");
_Static_assert(offsetof(vn_adapter_api, step) == 56, "api.step");
_Static_assert(offsetof(vn_adapter_api, natives_invoke) == 104, "api.natives_invoke");
_Static_assert(offsetof(vn_adapter_api, natives_file) == 112, "api.natives_file (v1.1: the v1.0 table ends here)");
_Static_assert(offsetof(vn_adapter_api, consent_prompt) == 120, "api.consent_prompt");
_Static_assert(offsetof(vn_adapter_api, consent_poll) == 128, "api.consent_poll");
_Static_assert(offsetof(vn_adapter_api, consent_indicator) == 136, "api.consent_indicator");
_Static_assert(sizeof(vn_consent_request) == 48, "vn_consent_request");
_Static_assert(offsetof(vn_consent_request, world_id) == 8, "consent_request.world_id");
_Static_assert(offsetof(vn_consent_request, resource) == 16, "consent_request.resource");
_Static_assert(offsetof(vn_consent_request, world_name) == 32, "consent_request.world_name");
_Static_assert(sizeof(vn_consent_result) == 16, "vn_consent_result");
_Static_assert(offsetof(vn_consent_result, decided_after_us) == 8, "consent_result.decided_after_us");

_Static_assert(sizeof(vn_core_config) == 48, "vn_core_config");
_Static_assert(offsetof(vn_core_config, client_build) == 16, "core_config.client_build");
_Static_assert(offsetof(vn_core_config, log) == 32, "core_config.log");
_Static_assert(sizeof(vn_core_pump_in) == 32, "vn_core_pump_in");
_Static_assert(offsetof(vn_core_pump_in, time_us) == 16, "pump_in.time_us");
_Static_assert(sizeof(vn_core_pump_out) == 32, "vn_core_pump_out");
_Static_assert(sizeof(vn_core_stats) == 128, "vn_core_stats");
_Static_assert(offsetof(vn_core_stats, assumed_caps_used) == 120, "stats.assumed_caps_used");
_Static_assert(sizeof(vn_core_event) == 24, "vn_core_event");
_Static_assert(sizeof(vn_core_entity) == 24, "vn_core_entity");
_Static_assert(sizeof(vn_core_scripts_config) == 80, "vn_core_scripts_config (ABI 1.2; unchanged in 1.3)");
_Static_assert(offsetof(vn_core_scripts_config, flags) == 4, "scripts_config.flags (VN_CORE_SCRIPTS_FLAG_*, ABI 1.3)");
_Static_assert(offsetof(vn_core_scripts_config, world_id) == 8, "scripts_config.world_id");
_Static_assert(offsetof(vn_core_scripts_config, world_name) == 16, "scripts_config.world_name");
_Static_assert(offsetof(vn_core_scripts_config, trusted_keys) == 32, "scripts_config.trusted_keys");
_Static_assert(offsetof(vn_core_scripts_config, trusted_key_count) == 40, "scripts_config.trusted_key_count");
_Static_assert(offsetof(vn_core_scripts_config, cache_dir) == 48, "scripts_config.cache_dir");
_Static_assert(offsetof(vn_core_scripts_config, tls_roots_pem) == 64, "scripts_config.tls_roots_pem");
_Static_assert(sizeof(vn_core_script_stats) == 208, "vn_core_script_stats (ABI 1.2)");
_Static_assert(offsetof(vn_core_script_stats, resources_running) == 8, "script_stats.resources_running");
_Static_assert(offsetof(vn_core_script_stats, events_delivered) == 160, "script_stats.events_delivered");
_Static_assert(offsetof(vn_core_script_stats, events_send_failed) == 200, "script_stats.events_send_failed");
#endif

_Static_assert(VN_ADAPTER_ABI_VERSION == 0x10001u, "adapter ABI v1.1");
_Static_assert(VN_CONSENT_KIND_BIT(VN_CONSENT_SCREEN_CAPTURE) == 0x10u, "consent kind bits");
_Static_assert(VN_CORE_ABI_VERSION == 0x10003, "core ABI v1.3 (1.2: vn_core_scripts_enable, vn_core_get_script_stats; 1.3: scripts flags)");
_Static_assert(VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS == 1, "host dev flag for private dev-world asset origins (ABI 1.3, W3secu-2)");
_Static_assert(VN_CORE_SCRIPTS_MAX_KEYS == 16, "trusted manifest keys per core");
_Static_assert(VN_CORE_CONNECT_TOKEN_BYTES == 2048, "netcode 1.03 connect token");
_Static_assert(VN_CORE_DISCONNECT_SERVER_CLOSED == 9, "disconnect reasons 7-9 (ABI 1.1)");
_Static_assert(VN_CAP_COUNT_V1 == 16u, "16 capability bits in v1.0");
_Static_assert(VN_E_INTERNAL == -12, "status space");

int main(void) {
    // The header macro must agree with offsetof for an entry present in v1.0.
    vn_adapter_api api = {0};
    api.struct_size = (uint32_t)sizeof(vn_adapter_api);
    api.natives_invoke = NULL;
    if (VN_ADAPTER_HAS(&api, natives_invoke)) {
        return 1; // null entry: not present
    }
    api.struct_size = (uint32_t)offsetof(vn_adapter_api, natives_invoke);
    if (VN_ADAPTER_HAS(&api, get_info)) {
        return 1; // get_info is NULL too
    }
    // A v1.0 table (112 bytes) has no v1.1 entry even when the memory behind it is non-null.
    api.consent_poll = (vn_status(*)(vn_adapter_instance*, uint64_t, vn_consent_result*))(uintptr_t)1;
    api.struct_size = 112u;
    if (VN_ADAPTER_HAS(&api, consent_poll)) {
        return 1;
    }
    api.struct_size = (uint32_t)sizeof(vn_adapter_api);
    return VN_ADAPTER_HAS(&api, consent_poll) ? 0 : 1;
}
