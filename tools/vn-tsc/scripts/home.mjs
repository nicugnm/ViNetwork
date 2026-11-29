// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Where vn-tsc builds and tests write: $VN_TSC_HOME, default ~/.cache/vinetwork/vn-tsc. Always
// outside the source tree (build.mjs refuses a VN_TSC_HOME inside it).

import { homedir } from "node:os";
import { join, resolve } from "node:path";

export function vnTscHome() {
    return process.env.VN_TSC_HOME ? resolve(process.env.VN_TSC_HOME) : join(homedir(), ".cache", "vinetwork", "vn-tsc");
}
