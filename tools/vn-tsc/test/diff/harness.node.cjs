// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Node side of the differential suite (ADR-0004 b.4): preloaded with `node --require` before a case
// compiled by tsc. Defines the global `out(line)` declared in harness.d.ts and prints the collected
// lines as one JSON object when the process exits (also after an uncaught error, so partial output
// is reported).
"use strict";
const { writeSync } = require("node:fs");
const lines = [];
Object.defineProperty(globalThis, "out", {
    value: function out(line) {
        if (typeof line !== "string") throw new TypeError(`out expects a string, got ${typeof line}`);
        lines.push(line);
    },
    writable: false,
    enumerable: false,
    configurable: false,
});
process.on("exit", () => {
    writeSync(1, JSON.stringify({ lines }) + "\n");
});
