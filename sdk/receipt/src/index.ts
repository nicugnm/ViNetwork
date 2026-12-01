// SPDX-License-Identifier: MIT OR Apache-2.0
// @vinetwork/receipt: verify ViNetwork gateway receipts (contracts §5.3 P6) in a Node owner backend.
//
// A mirror of the Rust reference verifier `vn_receipt::Verifier` (runtime/vn-receipt) for the `https://<host>`
// audience, tested against the shared vectors in ../test/vectors.json, which the Rust minter and verifier produce
// (sdk/receipt/vectors). It checks, in the reference order: the envelope encoding, the world, the key set signed under
// the pinned per-world attestation root (no rollback), the signing gateway's key and its validity window, the Ed25519
// signature (strict), the optional bound gateway, the audience, the optional event type and player, `exp` with a 2 s
// skew, the ≤30 s lifetime and the payload digest of the carried record.
//
// It does NOT remember spent receipts. Single use is the backend's job: store `Verified.spendKey` durably until
// `Verified.spendUntilMs` and refuse a second use (README.md, "What your backend must do").
//
// Layouts ([INVENTED] in ADR-0002 §D3 / vn-receipt, vn-types codec): little-endian integers, LEB128 varint lengths
// (canonical, ≤10 bytes), UTF-8 strings.
//   envelope  = version u8 (1) ‖ receipt ‖ record (varint length ≤768, bytes); ≤1024 bytes in total
//   receipt   = world u64 ‖ gateway u32 ‖ session u64 ‖ player u64 ‖ event_type str≤64 ‖ audience str≤128 ‖
//               payload_digest [32] ‖ attest_seq u64 ‖ tick u64 ‖ exp u64 (UTC ms) ‖ sig [64]
//   signed    = "vn-bus/receipt/v1\0" ‖ receipt without sig
//   key set   = version u64 ‖ count varint ≤1024 ‖ count × (gateway u32 ‖ key [32] ‖ not_before u64 ‖ not_after u64) ‖
//               sig [64]; signed = "vn-bus/receipt-key-set/v1\0" ‖ key set without sig; ≤65,664 bytes

import { createHash } from "node:crypto";

import { verifyStrict } from "./ed25519.ts";

/** Envelope version this verifier reads. */
export const ENVELOPE_VERSION = 1;
/** Largest envelope (`vn:types/core.receipt`). */
export const MAX_ENVELOPE = 1024;
/** Largest attested record (`@vn attest` events are ≤768 B). */
export const MAX_RECORD = 768;
/** Longest receipt lifetime, ms. */
export const MAX_LIFETIME_MS = 30_000n;
/** Default tolerated clock difference between a gateway and this verifier, ms ([INVENTED], ADR-0012 T13). */
export const DEFAULT_SKEW_MS = 2_000n;
/** Most keys in a key set. */
export const MAX_KEYS = 1024;
/** Largest encoded key set. */
export const MAX_KEYSET_BYTES = 1024 * 64 + 128;
/** Re-fetch the key set at least this often, ms (contracts P6). */
export const KEYSET_REFRESH_MS = 60_000;

const ID53_MAX = (1n << 53n) - 1n;
const U64_MAX = (1n << 64n) - 1n;
const RECEIPT_DOMAIN = new TextEncoder().encode("vn-bus/receipt/v1\0");
const KEYSET_DOMAIN = new TextEncoder().encode("vn-bus/receipt-key-set/v1\0");
// `ignoreBOM: true` keeps a leading U+FEFF in the string, as Rust's `str::from_utf8` does.
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The rule of a refused receipt: the `rule` of the security event (`P6.<check>`, threat model §9). */
export type ReceiptRule =
    | "P6.malformed"
    | "P6.keyset"
    | "P6.world"
    | "P6.signer"
    | "P6.signature"
    | "P6.bound_gateway"
    | "P6.audience"
    | "P6.event"
    | "P6.player"
    | "P6.exp"
    | "P6.lifetime"
    | "P6.digest";

/** A refused receipt. `rule` names the failed check; log it as `val.attest_invalid` (threat model §9). */
export class ReceiptError extends Error {
    readonly rule: ReceiptRule;
    constructor(rule: ReceiptRule, message: string) {
        super(message);
        this.name = "ReceiptError";
        this.rule = rule;
    }
}

/** Why a key set was refused. */
export type KeySetRule = "malformed" | "too_many_keys" | "bad_signature" | "rollback";

/** A refused key set. */
export class KeySetError extends Error {
    readonly rule: KeySetRule;
    constructor(rule: KeySetRule, message: string) {
        super(message);
        this.name = "KeySetError";
        this.rule = rule;
    }
}

/** One gateway's receipt key and the instants it may sign in (UTC ms). */
export interface GatewayKey {
    readonly gateway: number;
    readonly key: Uint8Array;
    readonly notBeforeMs: bigint;
    readonly notAfterMs: bigint;
}

/** A verified key set. */
export interface KeySet {
    readonly version: bigint;
    readonly keys: readonly GatewayKey[];
}

/** A decoded (not yet verified) receipt. */
export interface Receipt {
    readonly world: bigint;
    readonly gateway: number;
    readonly session: number;
    readonly player: number;
    readonly eventType: string;
    readonly audience: string;
    readonly payloadDigest: Uint8Array;
    readonly attestSeq: bigint;
    readonly tick: bigint;
    readonly expMs: bigint;
    readonly signature: Uint8Array;
    /** The bytes the gateway signed. */
    readonly signingInput: Uint8Array;
}

/** A decoded envelope. */
export interface Envelope {
    readonly receipt: Receipt;
    /** The attested event record: the canonical script-wire encoding of the event payload the gateway accepted. */
    readonly record: Uint8Array;
}

/** A verified receipt: act only for `player`, and only on `record`. */
export interface Verified {
    readonly gateway: number;
    readonly session: number;
    readonly player: number;
    readonly eventType: string;
    readonly record: Uint8Array;
    readonly attestSeq: bigint;
    readonly expMs: bigint;
    /** `<gateway>/<session>/<attestSeq>`: the single-use key. Refuse a receipt whose key you have already stored. */
    readonly spendKey: string;
    /** Keep the spend key at least until this UTC ms (`exp + skew`); after it the receipt is refused as expired. */
    readonly spendUntilMs: bigint;
}

/** Verifier configuration. */
export interface VerifierConfig {
    /** This world's id (u64). */
    readonly world: bigint | number | string;
    /** This backend's audience, `https://<host>` exactly as the event's `@vn attest audience=` names it. */
    readonly audience: string;
    /** The world's pinned attestation root: a 32-byte Ed25519 public key. */
    readonly root: Uint8Array;
    /** Tolerated clock difference, ms (default 2,000). */
    readonly skewMs?: bigint | number;
    /** Longest accepted lifetime, ms (default and maximum 30,000). */
    readonly maxLifetimeMs?: bigint | number;
}

/** What the caller expects of the receipt beyond world and audience. */
export interface Expect {
    /** The event type the call needs (`<package>/<interface>.<type>`). */
    readonly eventType?: string;
    /** The player the call acts for, if the caller asserts one. */
    readonly player?: bigint | number;
    /** The gateway the session is bound to, if the backend knows it (it usually does not; RES-4). */
    readonly boundGateway?: number;
}

class Malformed extends Error {}

class Reader {
    readonly #buf: Uint8Array;
    readonly #view: DataView;
    #pos = 0;

    constructor(buf: Uint8Array) {
        this.#buf = buf;
        this.#view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    }

    get pos(): number {
        return this.#pos;
    }

    #need(n: number): void {
        if (n > this.#buf.length - this.#pos) {
            throw new Malformed("truncated");
        }
    }

    u8(): number {
        this.#need(1);
        const v = this.#view.getUint8(this.#pos);
        this.#pos += 1;
        return v;
    }

    u32(): number {
        this.#need(4);
        const v = this.#view.getUint32(this.#pos, true);
        this.#pos += 4;
        return v;
    }

    u64(): bigint {
        this.#need(8);
        const v = this.#view.getBigUint64(this.#pos, true);
        this.#pos += 8;
        return v;
    }

    /** A `1 ≤ id < 2^53` id (session, player). */
    id53(): number {
        const v = this.u64();
        if (v === 0n || v > ID53_MAX) {
            throw new Malformed("id out of range");
        }
        return Number(v);
    }

    raw(n: number): Uint8Array {
        this.#need(n);
        const v = this.#buf.slice(this.#pos, this.#pos + n);
        this.#pos += n;
        return v;
    }

    /** A canonical unsigned LEB128 varint of at most 10 bytes (vn-types `read_varint_u64`). */
    varint(): bigint {
        let result = 0n;
        let shift = 0n;
        for (let index = 0; index < 10; index++) {
            const byte = this.u8();
            if (index === 9 && byte > 0x01) {
                throw new Malformed("varint overflow");
            }
            result |= BigInt(byte & 0x7f) << shift;
            if ((byte & 0x80) === 0) {
                if (index > 0 && byte === 0) {
                    throw new Malformed("non-canonical varint");
                }
                return result;
            }
            shift += 7n;
        }
        throw new Malformed("varint overflow");
    }

    len(max: number): number {
        const n = this.varint();
        if (n > BigInt(max)) {
            throw new Malformed("length exceeded");
        }
        return Number(n);
    }

    bytes(max: number): Uint8Array {
        return this.raw(this.len(max));
    }

    str(max: number): string {
        const b = this.bytes(max);
        try {
            return UTF8.decode(b);
        } catch {
            throw new Malformed("invalid UTF-8");
        }
    }

    finish(): void {
        if (this.#pos !== this.#buf.length) {
            throw new Malformed("trailing bytes");
        }
    }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
    }
    return diff === 0;
}

function u64(v: bigint | number | string, what: string): bigint {
    const n = typeof v === "bigint" ? v : BigInt(v);
    if (n < 0n || n > U64_MAX) {
        throw new RangeError(`${what} is not a u64`);
    }
    return n;
}

function satAdd(a: bigint, b: bigint): bigint {
    const s = a + b;
    return s > U64_MAX ? U64_MAX : s;
}

function satSub(a: bigint, b: bigint): bigint {
    return a > b ? a - b : 0n;
}

/** SHA-256 of the attested record (the receipt's `payload_digest`). */
export function payloadDigest(record: Uint8Array): Uint8Array {
    return new Uint8Array(createHash("sha256").update(record).digest());
}

/** Decodes envelope bytes (throws `ReceiptError("P6.malformed")`; never anything else). */
export function decodeEnvelope(bytes: Uint8Array): Envelope {
    if (bytes.length > MAX_ENVELOPE) {
        throw new ReceiptError("P6.malformed", "receipt envelope above 1024 bytes");
    }
    try {
        const r = new Reader(bytes);
        if (r.u8() !== ENVELOPE_VERSION) {
            throw new Malformed("unknown receipt envelope version");
        }
        const world = r.u64();
        const gateway = r.u32();
        const session = r.id53();
        const player = r.id53();
        const eventType = r.str(64);
        const audience = r.str(128);
        const payloadDigest = r.raw(32);
        const attestSeq = r.u64();
        const tick = r.u64();
        const expMs = r.u64();
        const signedEnd = r.pos;
        const signature = r.raw(64);
        const record = r.bytes(MAX_RECORD);
        r.finish();
        // The encoding is canonical, so the signed fields are exactly these bytes.
        const signingInput = concat(RECEIPT_DOMAIN, bytes.subarray(1, signedEnd));
        return {
            receipt: {
                world,
                gateway,
                session,
                player,
                eventType,
                audience,
                payloadDigest,
                attestSeq,
                tick,
                expMs,
                signature,
                signingInput,
            },
            record,
        };
    } catch (e) {
        if (e instanceof ReceiptError) {
            throw e;
        }
        const why = e instanceof Malformed ? e.message : "undecodable";
        throw new ReceiptError("P6.malformed", `malformed receipt: ${why}`);
    }
}

/** Decodes and verifies signed key-set bytes against the pinned root (throws `KeySetError`). */
export function verifyKeySet(signed: Uint8Array, root: Uint8Array): KeySet {
    if (signed.length > MAX_KEYSET_BYTES) {
        throw new KeySetError("too_many_keys", "receipt key set above the size bound");
    }
    let set: KeySet;
    let input: Uint8Array;
    let sig: Uint8Array;
    try {
        const r = new Reader(signed);
        const version = r.u64();
        const count = r.len(MAX_KEYS);
        const keys: GatewayKey[] = [];
        for (let i = 0; i < count; i++) {
            keys.push({ gateway: r.u32(), key: r.raw(32), notBeforeMs: r.u64(), notAfterMs: r.u64() });
        }
        const end = r.pos;
        sig = r.raw(64);
        r.finish();
        input = concat(KEYSET_DOMAIN, signed.subarray(0, end));
        set = { version, keys };
    } catch {
        throw new KeySetError("malformed", "malformed receipt key set");
    }
    if (!verifyStrict(root, input, sig)) {
        throw new KeySetError(
            "bad_signature",
            "receipt key set signature does not verify against the pinned attestation root",
        );
    }
    return set;
}

/**
 * Verifies receipts for one audience (an owner backend). Install the world's key set first and refresh it at least
 * every 60 s; then call `verify` once per incoming call with one fresh clock reading.
 */
export class ReceiptVerifier {
    readonly #world: bigint;
    readonly #audience: string;
    readonly #root: Uint8Array;
    readonly #skew: bigint;
    readonly #maxLifetime: bigint;
    #keys: KeySet | undefined;

    constructor(cfg: VerifierConfig) {
        if (cfg.root.length !== 32) {
            throw new RangeError("the attestation root is a 32-byte Ed25519 public key");
        }
        this.#world = u64(cfg.world, "world");
        this.#audience = cfg.audience;
        this.#root = Uint8Array.from(cfg.root);
        this.#skew = u64(cfg.skewMs ?? DEFAULT_SKEW_MS, "skewMs");
        this.#maxLifetime = u64(cfg.maxLifetimeMs ?? MAX_LIFETIME_MS, "maxLifetimeMs");
        if (this.#maxLifetime > MAX_LIFETIME_MS) {
            throw new RangeError("maxLifetimeMs is at most 30,000");
        }
    }

    /** The installed key-set version. */
    get keySetVersion(): bigint | undefined {
        return this.#keys?.version;
    }

    /** Installs signed key-set bytes (as `auth` serves them); refuses a set not newer than the installed one. */
    installKeySet(signed: Uint8Array): bigint {
        const set = verifyKeySet(signed, this.#root);
        const held = this.#keys;
        if (held !== undefined && set.version <= held.version) {
            throw new KeySetError("rollback", `receipt key set version ${set.version} is not newer than ${held.version}`);
        }
        this.#keys = set;
        return set.version;
    }

    /**
     * Verifies `envelope` (throws `ReceiptError`). `nowWallMs` is one fresh UTC wall-clock reading for this call
     * (default `Date.now()`); never reuse an earlier one. A returned receipt is NOT yet spent: check and store
     * `spendKey` before acting.
     */
    verify(envelope: Uint8Array, expect: Expect = {}, nowWallMs: bigint | number = Date.now()): Verified {
        const now = u64(typeof nowWallMs === "number" ? Math.floor(nowWallMs) : nowWallMs, "nowWallMs");
        const { receipt: r, record } = decodeEnvelope(envelope);
        if (r.world !== this.#world) {
            throw new ReceiptError("P6.world", "receipt of another world");
        }
        const keys = this.#keys;
        if (keys === undefined) {
            throw new ReceiptError("P6.keyset", "no receipt key set");
        }
        const grace = this.#maxLifetime;
        const candidates = keys.keys.filter(
            (k) =>
                k.gateway === r.gateway &&
                now >= satSub(k.notBeforeMs, this.#skew) &&
                now <= satAdd(satAdd(k.notAfterMs, grace), this.#skew),
        );
        if (candidates.length === 0) {
            throw new ReceiptError("P6.signer", "no valid key of the signing gateway");
        }
        if (!candidates.some((k) => verifyStrict(k.key, r.signingInput, r.signature))) {
            throw new ReceiptError("P6.signature", "bad receipt signature");
        }
        if (expect.boundGateway !== undefined && expect.boundGateway !== r.gateway) {
            throw new ReceiptError("P6.bound_gateway", "receipt signed by a gateway the session is not bound to");
        }
        if (r.audience !== this.#audience) {
            throw new ReceiptError("P6.audience", "receipt for another audience");
        }
        if (expect.eventType !== undefined && expect.eventType !== r.eventType) {
            throw new ReceiptError("P6.event", "receipt of another event");
        }
        if (expect.player !== undefined && BigInt(expect.player) !== BigInt(r.player)) {
            throw new ReceiptError("P6.player", "receipt of another player");
        }
        if (now > satAdd(r.expMs, this.#skew)) {
            throw new ReceiptError("P6.exp", "receipt expired");
        }
        if (r.expMs > satAdd(satAdd(now, this.#maxLifetime), this.#skew)) {
            throw new ReceiptError("P6.lifetime", "receipt lifetime above the maximum");
        }
        if (!equalBytes(payloadDigest(record), r.payloadDigest)) {
            throw new ReceiptError("P6.digest", "attested record does not match its digest");
        }
        return {
            gateway: r.gateway,
            session: r.session,
            player: r.player,
            eventType: r.eventType,
            record,
            attestSeq: r.attestSeq,
            expMs: r.expMs,
            spendKey: `${r.gateway}/${r.session}/${r.attestSeq}`,
            spendUntilMs: satAdd(r.expMs, this.#skew),
        };
    }
}
