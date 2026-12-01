// SPDX-License-Identifier: MIT OR Apache-2.0
//
// C++23 compile and layout test for both client ABI headers (contracts rev 3 sec. 4.3: no exceptions or RTTI across
// abi/). Checks that every table entry and every vn_core_* function is noexcept in C++, so a throwing C++ function
// cannot be stored in a vn_adapter_api (ADR-0005 sec. 11), and that the layouts match the C pins.
#include <cstddef>
#include <type_traits>

#include "vn_adapter.h"
#include "vn_client_core.h"

static_assert(std::is_standard_layout_v<vn_adapter_api> && std::is_trivially_copyable_v<vn_adapter_api>);
static_assert(std::is_standard_layout_v<vn_transform> && std::is_trivially_copyable_v<vn_transform>);
static_assert(std::is_standard_layout_v<vn_core_stats> && std::is_trivially_copyable_v<vn_core_stats>);
static_assert(sizeof(vn_adapter_api) == 144 && offsetof(vn_adapter_api, natives_invoke) == 104);
static_assert(offsetof(vn_adapter_api, natives_file) == 112 && offsetof(vn_adapter_api, consent_indicator) == 136);
static_assert(sizeof(vn_consent_request) == 48 && sizeof(vn_consent_result) == 16);
static_assert(std::is_standard_layout_v<vn_consent_request> && std::is_trivially_copyable_v<vn_consent_result>);
static_assert(sizeof(vn_core_stats) == 128 && sizeof(vn_core_entity) == 24);
static_assert(sizeof(vn_core_scripts_config) == 80 && sizeof(vn_core_script_stats) == 208);
static_assert(offsetof(vn_core_scripts_config, flags) == 4 && VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS == 1);
static_assert(VN_CORE_ABI_VERSION == 0x10003);
static_assert(std::is_standard_layout_v<vn_core_scripts_config> && std::is_trivially_copyable_v<vn_core_script_stats>);

// Every function-pointer type in the table is noexcept.
template <typename F> constexpr bool is_noexcept_fnptr = false;
template <typename R, typename... A> constexpr bool is_noexcept_fnptr<R (*)(A...) noexcept> = true;
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::get_info)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::create)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::destroy)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::get_capabilities)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::get_capability_info)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::set_frame_callback)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::step)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::entity_spawn)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::entity_despawn)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::entity_get_transform)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::entity_set_transform)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::get_local_player)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::natives_invoke)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::natives_file)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::consent_prompt)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::consent_poll)>);
static_assert(is_noexcept_fnptr<decltype(vn_adapter_api::consent_indicator)>);
static_assert(is_noexcept_fnptr<vn_adapter_frame_fn> && is_noexcept_fnptr<vn_adapter_log_fn>);
static_assert(is_noexcept_fnptr<vn_adapter_query_fn>);

// A potentially-throwing function does not convert to the table's noexcept pointer type. Only named in decltype, so
// [[maybe_unused]] (clang's -Wunneeded-internal-declaration under -Werror).
[[maybe_unused]] static vn_status may_throw(vn_adapter_info*) { return VN_OK; }
static_assert(!std::is_convertible_v<decltype(&may_throw), decltype(vn_adapter_api::get_info)>);

// The core's exports are declared noexcept in C++ (they never unwind: ffi_guard + Rust's abort-on-escape).
static_assert(noexcept(vn_core_abi_version()));
static_assert(noexcept(vn_core_pump(nullptr, nullptr, nullptr)));
static_assert(noexcept(vn_core_create(nullptr, nullptr, nullptr, nullptr)));
static_assert(noexcept(vn_core_connect_token(nullptr, nullptr, 0, 0)));
static_assert(noexcept(vn_core_scripts_enable(nullptr, nullptr)));
static_assert(noexcept(vn_core_get_script_stats(nullptr, nullptr)));

int main() { return VN_ADAPTER_ABI_MAJOR_OF(VN_ADAPTER_ABI_VERSION) == 1u ? 0 : 1; }
