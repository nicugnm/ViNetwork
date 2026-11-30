<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# economy-safely: money in the owner's own service (non-normative)

ViNetwork ships no economy, ledger, inventory or game database (D11). This example shows how an owner keeps money
in a service of their own (any language, any database) and calls it from a resource over HTTP without giving a
compromised script, a cheating client or a crash a way to mint money. It follows ADR-0004 §e, with an HTTP service in
place of a database plugin, and the SEC4-9 review fixes (no amounts or player ids from the script, no bystanders in
a lease).

| Path | What |
|---|---|
| `vn-resource.toml` | requests `http` (one exact host) and `leases`; config `economy_url`, `job_ttl_s`; three area sets |
| `schema.wit` | attested `buy-request` and `deliver`, plain `take-job`, `notice` back to the player |
| `src/sim/main.ts` | the shop counter and the delivery job |
| `src/client/main.ts` | `/buy <item> [count]`, `/job <route>`, `/deliver <route>` |

## The primitives it uses

| Primitive | Where | What it prevents |
|---|---|---|
| Typed, validated events | `schema.wit` | out-of-range items, counts and routes never reach a handler |
| Authorization in the handler | `areas.near`, `areas.at` | buying away from a counter, delivering away from the drop-off |
| Attested events and receipts (P6) | `attest audience=https://economy.owner.example`, `receipt: ctx.receipt` | a script spending for a player who did not click; the service reads player, item, count and route from the verified receipt |
| Idempotency keys (P3) | `idempotent: true`; `idem: durableKey([lease.key, epoch, "deliver"])` | a retry, a lost reply or a crash replay applying twice |
| Fenced leases (P4) | `leases.acquire(key, { holder: { entity: ped } })`, `fence: lease` | two runners on one route, a stale runner after a cell crash, a split across copies collecting twice |
| `egress` credentials | world config, not the resource | an API token in a bundle or a config every script child can read |

The script never sends a price, a payout, an amount or a player id, and it never makes up a new idempotency key for
a retry.

## The owner's service: what it must do

Requests come from `egress` (the framework's outbound broker) over HTTPS to an allow-listed host. Header names
other than `Idempotency-Key` are `vn-egress`'s current [INVENTED] spellings.

| Request | Headers |
|---|---|
| `POST /v1/purchases` (no body) | `Authorization` (the credential the operator configured in egress for this resource and host), `Idempotency-Key`, `VN-Receipt` (base64) |
| `POST /v1/deliveries` (no body) | the same, plus `VN-Fence: <resource>/<percent-encoded lease key>;epoch=<n>` |

Each request is one database transaction:

1. **Idempotency:** insert the `Idempotency-Key` under a unique index. On a conflict, return the stored response
   unchanged (status 200) and stop.
2. **Receipt:** verify `VN-Receipt` (signature, audience `https://economy.owner.example`, freshness, single use).
   Take the player and the event's fields (item and count, or route) from the verified record only. Refuse with
   403 when it does not verify.
3. **Fence (deliveries):** read the highest epoch stored for the lease key. Refuse an epoch below it with 409; store
   the new one otherwise.
4. **Amounts:** price the purchase from the service's own catalog; pay the route from its own route table.
5. **Balances:** move the units, refusing a negative balance with 402.
6. **Commit** the movement together with the stored response for the idempotency key, then answer 200 or 201.

Why it holds: a client only sends ids, counts and clicks. A click buys at most once (a single-use receipt and one
idempotency key across retries). A compromised script child cannot spend for a player who did not click, because
the service wants that player's fresh receipt. A route pays once per lease epoch, and only the current holder's call
gets past `egress`'s admission check; the service still refuses older epochs, so a replay from before a crash or
from a split world collects nothing.

## Build

```sh
vn check sdk/examples/economy-safely       # needs the pinned vn-tsc (node tools/vn-tsc/scripts/build.mjs)
vn build sdk/examples/economy-safely --out /tmp/economy
vn verify sdk/examples/economy-safely --bundle /tmp/economy
```

The operator grants `http` (destination `economy.owner.example`) and `leases` in world config, and configures the
service's credential for this resource in `egress`.

## Limits and pending pieces

- The SDK receipt verifier for owner services (ADR-0006 §10, Rust and TypeScript) is not published yet; step 2
  needs it.
- `egress` refuses every fenced call until the cell manager's lease admission is wired (vn-egress TODO(M2)); until
  then every delivery would answer `not-your-job`.
- The ADR-0004 §e test (handoffs, Space changes, Cell crashes at 0.5 C and 0.9 C, VM taints, retries, lost replies,
  replayed receipts, a split holder; conserved balances and one effect per key) needs the runtime running in a world
  and an HTTP mock service. It is not written yet.
- Not runnable in a world yet (see `../README.md`). `economy.owner.example` is a placeholder host.
