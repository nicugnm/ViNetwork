// SPDX-License-Identifier: MIT OR Apache-2.0
// dyn-deps self-test fixture: our own trivial code, built under the soname of a library
// the policy must refuse (e.g. libreadline.so.8). It contains no third-party code.
int vn_fixture_symbol(void) { return 42; }
