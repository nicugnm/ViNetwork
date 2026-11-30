// SPDX-License-Identifier: MIT OR Apache-2.0
// Non-normative example (D11, ADR-0004 §e): owner code for a shop counter and a delivery job whose money lives in
// the owner's own economy service, reached over HTTP. What makes it safe is what the script does NOT do:
// - it never sends a price, a payout, an amount or a player id: the service takes the player and the event fields
//   from the gateway receipt (P6) it verifies itself, and prices and payouts from its own tables;
// - it never retries with a fresh key: every call carries an idempotency key (P3), so a retry, a lost reply or a
//   crash replay is applied once;
// - payouts for a route are fenced (P4): only the current lease holder's call is admitted, and the service refuses
//   an epoch lower than one it has seen, so a stale runner, a split world or an old replay cannot collect twice.
import { areas, config, durableKey, entities, http, leases, log, net, players } from "@vn/sim";
import type { HttpError, PlayerId, Response } from "@vn/sim";
import { BuyRequest, Deliver, Notice, TakeJob } from "@gen/example-economy-safely";
import type { Outcome } from "@gen/example-economy-safely";

const COUNTERS = "example-economy-safely.counters";
const DEPOTS = "example-economy-safely.depots";
const DROP_OFFS = "example-economy-safely.drop-offs";
/** How close to a counter or a depot a player must stand (metres) [INVENTED]. */
const REACH_M = 3;
/** Owner service deadline per attempt (ms) [INVENTED]. */
const SERVICE_TIMEOUT_MS = 5000;

function baseUrl(): string {
    const v = config.get("economy_url");
    return v !== undefined && v.tag === "text" ? v.val : "https://economy.owner.example";
}

function jobTtl(): number {
    const v = config.get("job_ttl_s");
    return v !== undefined && v.tag === "number" ? v.val : 900;
}

function notify(player: PlayerId, outcome: Outcome, route: number): void {
    net.emitTo(player, Notice, { outcome, route });
}

/** One lease key per route, under this resource's prefix. */
function routeKey(route: number): string {
    return `example-economy-safely.route-${route}`;
}

/** Maps the service's answer to what the player is told. 200 includes a replay: the service returns the result it
 * stored for that idempotency key. */
function outcomeOf(r: VnResult<Response, HttpError>, success: Outcome): Outcome {
    if (!r.ok) {
        // `stale-lease`: egress asked the lease authority and the caller is not the current holder (nothing was sent).
        return r.error.tag === "stale-lease" ? "not-your-job" : "unavailable";
    }
    switch (r.value.status) {
        case 200:
        case 201:
            return success;
        case 402:
            return "declined"; // the service's own rule, e.g. not enough funds
        case 409:
            return "not-your-job"; // a newer lease epoch was already paid, or the receipt was already spent
        default:
            return "failed";
    }
}

// The shop: a click at a counter becomes one purchase, at most once.
net.on(BuyRequest, async (player, _req, ctx) => {
    // Validation (ranges, rate) already happened at the gateway; authorization is ours: you buy at a counter.
    const ped = players.ped(player);
    if (ped === undefined || !areas.near(ped, COUNTERS, REACH_M)) {
        notify(player, "too-far", 0);
        return;
    }
    if (ctx.receipt === undefined) {
        notify(player, "failed", 0); // attested events always carry a receipt; refuse rather than guess
        return;
    }
    const r = await http.fetch(`${baseUrl()}/v1/purchases`, {
        method: "post",
        // No body: the service reads player, item and count from the receipt it verifies (P6). Sending them here
        // would only invite the service to trust a script.
        receipt: ctx.receipt,
        // Retries carry one Idempotency-Key, by default the CallId of this entry (P3); the receipt is single-use.
        idempotent: true,
        timeoutMs: SERVICE_TIMEOUT_MS,
    });
    notify(player, outcomeOf(r, "purchased"), 0);
});

// The delivery job: one runner per route world-wide. The holder is the runner's own ped, so bystanders and
// players in other copies of the area are never members.
net.on(TakeJob, async (player, req) => {
    const ped = players.ped(player);
    if (ped === undefined || !areas.near(ped, DEPOTS, REACH_M)) {
        notify(player, "too-far", req.route);
        return;
    }
    const r = await leases.acquire(routeKey(req.route), { holder: { entity: ped }, ttlS: jobTtl(), cooldownS: 30 });
    notify(player, r.ok ? "job-taken" : "job-busy", req.route);
});

net.on(Deliver, async (player, req, ctx) => {
    const ped = players.ped(player);
    if (ped === undefined || areas.at(DROP_OFFS, entities.position(ped)) !== `route-${req.route}`) {
        notify(player, "too-far", req.route);
        return;
    }
    const view = await leases.view(routeKey(req.route));
    if (view === undefined || ctx.receipt === undefined) {
        notify(player, "not-your-job", req.route);
        return;
    }
    const lease = view.lease;
    const r = await http.fetch(`${baseUrl()}/v1/deliveries`, {
        method: "post",
        receipt: ctx.receipt,
        // egress asks the lease authority to admit (key, epoch) for this caller before a byte is sent, and sends
        // `VN-Fence` so the service refuses an epoch lower than the highest it has seen for the key (P4).
        fence: lease,
        // One payout per lease epoch, whatever retries, crashes or replays happen (P3).
        idempotent: true,
        idem: durableKey([lease.key, String(lease.epoch), "deliver"]),
        timeoutMs: SERVICE_TIMEOUT_MS,
    });
    const outcome = outcomeOf(r, "delivered");
    if (outcome === "delivered") {
        try {
            await leases.release(lease);
        } catch {
            // the lease expires on its own; the next runner gets a higher epoch either way
        }
    }
    notify(player, outcome, req.route);
});

log.info("economy-safely loaded");
