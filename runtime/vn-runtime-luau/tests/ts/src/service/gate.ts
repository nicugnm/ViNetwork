// SPDX-License-Identifier: MIT OR Apache-2.0
// A TypeScript connection hook (tests/ts_runtime.rs; J3, ADR-0004 revision 4.2 §d.4.1), compiled by vn-tsc against
// the generated typings: it defers the join through the live `pending-join` handle, waits 30 s (longer than the 20 s
// service-call deadline, which hook entries do not have), updates the message and decides.
import * as vn from "@vn/service";

vn.connection.onRequest(async (player, _claims, build, join) => {
    join.defer({ tag: "text", val: `checking player ${player}` });
    await vn.sleep(30_000);
    join.update({ tag: "text", val: "almost there" });
    if (build !== "1") {
        return { tag: "deny", val: { tag: "text", val: "update your client to build 1" } };
    }
    return { tag: "accept" };
});
