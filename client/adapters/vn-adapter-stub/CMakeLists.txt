# SPDX-License-Identifier: MIT OR Apache-2.0
#
# vn_adapter_stub: C++23 shared library implementing abi/vn_adapter.h (ADR-0005). Exports only vn_adapter_query.
add_library(vn_adapter_stub SHARED src/stub_adapter.cpp)
target_link_libraries(vn_adapter_stub PRIVATE vn_abi)
set_target_properties(vn_adapter_stub PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
vn_target_defaults(vn_adapter_stub)
