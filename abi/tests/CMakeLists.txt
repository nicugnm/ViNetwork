# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Layout and compile tests for the client ABI headers (ADR-0001 rev 4 sec. 3), included from client/CMakeLists.txt.
add_executable(vn_abi_layout_c layout.c)
target_link_libraries(vn_abi_layout_c PRIVATE vn_abi)
vn_target_defaults(vn_abi_layout_c)
add_test(NAME abi.layout.c COMMAND vn_abi_layout_c)

add_executable(vn_abi_layout_cpp layout.cpp)
target_link_libraries(vn_abi_layout_cpp PRIVATE vn_abi)
vn_target_defaults(vn_abi_layout_cpp)
add_test(NAME abi.layout.cpp COMMAND vn_abi_layout_cpp)
