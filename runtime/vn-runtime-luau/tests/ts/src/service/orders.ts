// SPDX-License-Identifier: MIT OR Apache-2.0
// A TypeScript service side (tests/ts_runtime.rs), compiled by vn-tsc against the generated typings: an `async`
// serve handler answers when its promise settles, a handler that throws answers nothing, and a turn its caller
// abandoned (a service call cancelled at its deadline) never continues past an `await`.
import * as vn from "@vn/service";

vn.services.serve("orders", async (method, _args, _ctx) => {
    vn.log.info(`start ${method}`);
    await vn.sleep(100);
    vn.log.info(`end ${method}`);
    if (method === "fail") {
        throw "boom";
    }
    return { ok: true, value: buffer.fromstring(`late:${method}`) };
});
