// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The differential suite's only host function (ADR-0004 b.4). Node: harness.node.cjs; Luau:
// tools/vn-tsc/runner. Every case writes its observable results as lines; the two sides must agree.

/** Appends one output line. */
declare function out(this: void, line: string): void;
