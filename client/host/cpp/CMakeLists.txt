# SPDX-License-Identifier: MIT OR Apache-2.0
#
# vn::host (C++23 static library: adapter loader + pump loop over both client ABIs) and vn_host_smoke, which links
# the vn-client-core staticlib from cargo (ADR-0001 rev 4 sec. 1, sec. 3; follow-up 4 "client FFI spike").
set(_core "${VN_CARGO_TARGET_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}vn_client_core${CMAKE_STATIC_LIBRARY_SUFFIX}")
find_package(Threads REQUIRED)

add_library(vn_host STATIC vn_host.cpp)
add_library(vn::host ALIAS vn_host)
target_include_directories(vn_host PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(vn_host PUBLIC vn_abi "${_core}" Threads::Threads ${CMAKE_DL_LIBS})
if(APPLE)
    # On macOS, libSystem provides POSIX rt/util/pthread/dl symbols; librt does not exist.
    target_link_libraries(vn_host PUBLIC m)
elseif(UNIX)
    # rustc --print native-static-libs for the staticlib: -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc
    target_link_libraries(vn_host PUBLIC m rt util)
endif()
vn_target_defaults(vn_host)

add_executable(vn_host_smoke host_smoke.cpp)
target_link_libraries(vn_host_smoke PRIVATE vn::host)
vn_target_defaults(vn_host_smoke)

set(_mock "${VN_CARGO_TARGET_DIR}/${CMAKE_SHARED_LIBRARY_PREFIX}vn_adapter_mock${CMAKE_SHARED_LIBRARY_SUFFIX}")
add_test(NAME host.smoke.stub COMMAND vn_host_smoke $<TARGET_FILE:vn_adapter_stub> --frames 600 --inject-panic)
add_test(NAME host.smoke.mock COMMAND vn_host_smoke "${_mock}" --frames 600 --inject-panic)
