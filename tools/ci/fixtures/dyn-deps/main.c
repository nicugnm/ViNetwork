// SPDX-License-Identifier: MIT OR Apache-2.0
// dyn-deps self-test fixture: a trivial executable. The self-test links it against
// seeded shared libraries (built from fake-lib.c) to plant forbidden DT_NEEDED entries.
int main(void) { return 0; }
