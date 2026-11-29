# SPDX-License-Identifier: MIT OR Apache-2.0
#
# vn_adapter_conformance (ADR-0005 sec. 12), run against the stub and, when VN_CARGO_TARGET_DIR is given, the mock.
add_executable(vn_adapter_conformance conformance.cpp)
target_link_libraries(vn_adapter_conformance PRIVATE vn_abi ${CMAKE_DL_LIBS})
find_package(Threads REQUIRED)
target_link_libraries(vn_adapter_conformance PRIVATE Threads::Threads)
vn_target_defaults(vn_adapter_conformance)

# Both adapters treat model 0 as invalid and UINT64_MAX as unknown (their synthetic model tables).
add_test(NAME conformance.stub
         COMMAND vn_adapter_conformance $<TARGET_FILE:vn_adapter_stub> --model 1 --unknown-model 18446744073709551615)

if(VN_CARGO_TARGET_DIR)
    set(_mock "${VN_CARGO_TARGET_DIR}/${CMAKE_SHARED_LIBRARY_PREFIX}vn_adapter_mock${CMAKE_SHARED_LIBRARY_SUFFIX}")
    add_test(NAME conformance.mock COMMAND vn_adapter_conformance "${_mock}" --model 1
                                           --unknown-model 18446744073709551615)
endif()
