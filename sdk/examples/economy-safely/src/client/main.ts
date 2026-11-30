// SPDX-License-Identifier: MIT OR Apache-2.0
// Non-normative example (D11): the client side of economy-safely. It sends ids, counts and clicks only. There is
// no UI API yet (ADR-0009), so commands drive it and the client log shows the outcomes.
import { commands, log, net } from "@vn/client";
import { BuyRequest, Deliver, Notice, TakeJob } from "@gen/example-economy-safely";
import type { Outcome } from "@gen/example-economy-safely";

const MESSAGES: Readonly<Record<Outcome, string>> = {
    purchased: "Purchased.",
    declined: "The shop declined the purchase.",
    "job-taken": "Route taken: bring the crate to its drop-off.",
    "job-busy": "Someone else is running that route.",
    delivered: "Delivered. The service paid you for the route.",
    "not-your-job": "That route is not yours (or it was already paid).",
    "too-far": "You are not at the right place for that.",
    unavailable: "The shop is not reachable right now; try again.",
    failed: "That did not work.",
};

/** An integer in [min, max] parsed from a command argument, or undefined. */
function intArg(text: string | undefined, min: number, max: number): number | undefined {
    if (text === undefined) {
        return undefined;
    }
    const n = parseInt(text, 10);
    return Number.isInteger(n) && n >= min && n <= max ? n : undefined;
}

net.on(Notice, (n) => {
    const route = n.route > 0 ? ` (route ${n.route})` : "";
    log.info(`${MESSAGES[n.outcome]}${route}`);
});

commands.register("buy", { help: "Buy at a counter: /buy <item 1-500> [count 1-10]" }, (inv) => {
    const item = intArg(inv.args[0], 1, 500);
    const count = inv.args[1] === undefined ? 1 : intArg(inv.args[1], 1, 10);
    if (item === undefined || count === undefined) {
        log.warn("usage: /buy <item 1-500> [count 1-10]");
        return;
    }
    net.emit(BuyRequest, { item, count });
});

commands.register("job", { help: "Take a delivery route at its depot: /job <route 1-16>" }, (inv) => {
    const route = intArg(inv.args[0], 1, 16);
    if (route === undefined) {
        log.warn("usage: /job <route 1-16>");
        return;
    }
    net.emit(TakeJob, { route });
});

commands.register("deliver", { help: "Hand the crate in at the drop-off: /deliver <route 1-16>" }, (inv) => {
    const route = intArg(inv.args[0], 1, 16);
    if (route === undefined) {
        log.warn("usage: /deliver <route 1-16>");
        return;
    }
    net.emit(Deliver, { route });
});
