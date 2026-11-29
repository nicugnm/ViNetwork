# SPDX-License-Identifier: MIT OR Apache-2.0
#
# C++ host side. vn-mock-client (the Rust binary in this directory) is built by cargo; the C++ FFI smoke host below
# links the vn-client-core staticlib and loads an adapter at run time (ADR-0001 rev 4 follow-up 4, first slice).
if(VN_CARGO_TARGET_DIR)
    add_subdirectory(cpp)
endif()
