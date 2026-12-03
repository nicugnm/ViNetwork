<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# @vinetwork/receipt: verify gateway receipts in a Node owner backend

A ViNetwork world can attest client events for your backend: an event declared with
`@vn attest audience=https://<your-host>` gets a **receipt** from the player's gateway (contracts §5.3 P6, ADR-0006
§2). Your resource's script forwards the receipt bytes (`ctx.receipt`) with its HTTP call; your backend verifies them
with this package before acting for the player.

This is the TypeScript mirror of the Rust reference verifier (`runtime/vn-receipt`, `vn_receipt::Verifier`). Both
are tested on the same vectors (`test/vectors.json`), which the Rust minter and verifier generate
(`sdk/receipt/vectors`, `cargo test -p vn-receipt-vectors`), so every verdict here is the Rust verdict.

Status: M2, non-published (`private: true`); npm distribution follows ADR-0006 §10. Node ≥ 22.18 runs the
TypeScript sources directly (type stripping); no dependencies.

## Use

```ts
import { ReceiptVerifier, ReceiptError } from "@vinetwork/receipt";

const verifier = new ReceiptVerifier({
    world: process.env.VN_WORLD_ID!,          // the world's id
    audience: "https://shop.example.org",      // exactly the event's `audience=`
    root: attestationRootPublicKey,            // 32 bytes, pinned out of band (operator)
    minVersion: await loadPersistedKeySetVersion(), // MUST in production: the highest version you installed before
});
const version = verifier.installKeySet(await fetchKeySet()); // the signed set the world serves; refresh ≤ every 60 s
await persistKeySetVersion(version);           // MUST in production (see below)

try {
    // `eventType` is required: the one event this endpoint accepts (a ConfigError is thrown without it).
    const r = verifier.verify(receiptBytes, { eventType: "acme:shop/types.buy-request" });
    // Single use (your job, see below): insert r.spendKey with expiry r.spendUntilMs; refuse if it already exists.
    // Then act only for r.player, only on r.record.
} catch (e) {
    if (e instanceof ReceiptError) {
        // refuse; log e.rule as security event `val.attest_invalid`
    }
}
```

## What it checks (in the reference order)

Receipts are **version 2** (contracts revision 4.4, ADR-0006 revision 4.3): they name the **declaring resource**, the
resource whose WIT package declares the event. There is no version-1 reader.

1. The envelope decodes (≤1024 bytes, version 2, canonical encoding, a valid resource name, event type ≤160 bytes,
   record ≤512 bytes) → `P6.malformed`.
2. The receipt is for this world → `P6.world`.
3. A key set is installed → `P6.keyset`, and it is fresh: signed (its `version`, UTC ms) at most `maxAgeMs` ago,
   10 min by default → `P6.keyset_stale`. Key sets verify against the pinned root, never roll back, are never below
   `minVersion` and are refused at install when already stale (`KeySetError`: `malformed`, `too_many_keys`,
   `bad_signature`, `rollback`, `stale`).
4. The signing gateway has a key valid now (± 2 s skew, plus 30 s grace after the key's last signing instant)
   → `P6.signer`, and the Ed25519 signature verifies **strictly** → `P6.signature`.
5. The declaring resource is the resource of the event type's package: `<ns>:<name>/<interface>.<record>` belongs to
   `<ns>-<name>` (the package rule, `packageResource`) → `P6.resource`. So an event id names its resource, and no other
   resource can obtain receipts for it.
6. Optional: the session's bound gateway (`expect.boundGateway`; backends usually cannot know it, threat model
   RES-4) → `P6.bound_gateway`.
7. The audience is this backend → `P6.audience`.
8. The event type is the one this endpoint accepts (`expect.eventType`, **required**) → `P6.event`; optional: the
   player the call acts for → `P6.player`.
9. Not expired: `now ≤ exp + 2 s` → `P6.exp`; lifetime ≤ 30 s: `exp ≤ now + 30 s + 2 s` → `P6.lifetime`.
10. The carried record matches the signed SHA-256 digest → `P6.digest`.

`verifier.evidence(bytes, { player?, boundGateway? })` runs the same checks except audience and event type: it tells
you which player sent *some* attested event in the last 30 s. Use it for reads only; never act on its record, and
never let it replace a spend for a call that changes anything.

Strict Ed25519 matters: Node's `crypto.verify` (OpenSSL 3.5) accepts `R = identity, s = 0` for a small-order public
key and **any** message. The verifier refuses small-order keys and small-order `R`, as `ed25519-dalek`'s
`verify_strict` does (`src/ed25519.ts`; a test pins the OpenSSL behaviour).

## What your backend must do

- **Single use.** The verifier keeps no state about spent receipts. Store `spendKey`
  (`<gateway>/<session>/<attestSeq>`) in a durable table with a unique constraint *before* acting, and refuse a
  receipt whose key exists. Keep each record at least until `spendUntilMs` (UTC). An at-least-once retry of the same
  call must not spend twice: tie the stored key to your own idempotency key (the call's `idem`), and answer a retry
  with the stored result.
- **Eviction must not revive receipts.** If you delete expired records, also keep the largest `exp` you deleted
  (a watermark) and refuse every receipt with `expMs ≤ watermark`; otherwise a backward step of your clock after a
  deletion makes a spent receipt look fresh again (this is what the Rust verifier does).
- **A replay store that is not durable** (in memory) forgets spends on restart: for 34 s after start, refuse receipts
  with `expMs − 30 000 < startWallMs + 2 000` (issued before you started), as the Rust verifier does when
  `persistent_replay` is off.
- **One fresh clock reading per call.** Pass nothing (uses `Date.now()`) or a reading taken for this call; never a
  cached one. Your host's wall clock must be within the 2 s skew of the world's gateways (ADR-0012 T13).
- **Key set.** Fetch the signed key-set bytes over HTTPS at least every 60 s and install them; a refused set keeps
  the installed one. Pin the attestation root out of band (from the operator), never from the same fetch. The world
  re-signs the set at least every 60 s and at once when a gateway key is added, expires or is revoked; a set more
  than 10 min old (`maxAgeMs`, at most 1 h) is refused, and receipts are refused `P6.keyset_stale` while yours is
  that old, so a backend cut off from the world stops accepting keys the world has since revoked.
- **Persist the key-set version (MUST in production).** Store the version `installKeySet` returns, durably, and pass
  it back as `minVersion` when your backend restarts. Without it, a restarted backend may be fed an older signed set
  (one that still lists a revoked gateway key) and accept it for up to 10 min.
- **Name the event.** `verify` throws `ConfigError` without `expect.eventType`. Each endpoint accepts exactly one
  event type; a receipt of any other event (including a look-alike declared by another resource) is refused.
- **Bound arguments.** If your call carries arguments the player chose (item, count), compare them with the attested
  `record` (the canonical script-wire encoding of the event payload) instead of trusting the script. A decoder for
  that encoding is not part of this package yet.

## Tests

```sh
cd sdk/receipt && node --test test/verify.test.ts   # Node ≥ 22.18
cargo test -p vn-receipt-vectors                      # the vectors are fresh (VN_RECEIPT_VECTORS_BLESS=1 rewrites)
```

Layouts and constants are `[INVENTED]` in `runtime/vn-receipt` (pending network-architect and security-engineer
ratification); this package follows them exactly and the vectors fail if either side drifts.
