// SPDX-License-Identifier: MIT OR Apache-2.0
// Strict Ed25519 verification for receipt and key-set signatures, matching `ed25519_dalek::VerifyingKey::verify_strict`
// (the Rust reference verifier, `runtime/vn-receipt`): on top of RFC 8032 verification (Node's `crypto.verify`, which
// already requires a canonical `s` and compares the re-encoded `R`), refuse
//   - a public key that does not decode to a curve point,
//   - a public key of small order (a "weak" key: with it, `R = identity, s = 0` verifies for every message),
//   - a signature whose `R` does not decode or has small order.
// Decoding follows curve25519-dalek: `y` is reduced modulo p (non-canonical encodings of small-order points are
// therefore caught too) and the sign bit of a zero `x` is not an error.

import { createPublicKey, verify as nodeVerify } from "node:crypto";

const P = (1n << 255n) - 19n;

function mod(a: bigint): bigint {
    const r = a % P;
    return r >= 0n ? r : r + P;
}

function pow(base: bigint, exp: bigint): bigint {
    let result = 1n;
    let b = mod(base);
    let e = exp;
    while (e > 0n) {
        if (e & 1n) {
            result = (result * b) % P;
        }
        b = (b * b) % P;
        e >>= 1n;
    }
    return result;
}

function inv(a: bigint): bigint {
    return pow(a, P - 2n);
}

/** d = -121665 / 121666. */
const D = mod(-121665n * inv(121666n));
/** sqrt(-1) = 2^((p-1)/4). */
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

/** A point in extended coordinates (X:Y:Z:T). */
interface Point {
    x: bigint;
    y: bigint;
    z: bigint;
    t: bigint;
}

function littleEndian(bytes: Uint8Array): bigint {
    let n = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) {
        n = (n << 8n) | BigInt(bytes[i] ?? 0);
    }
    return n;
}

/** Decodes a compressed Edwards point, or `undefined` if `y` is not the y-coordinate of a curve point. */
export function decompress(encoded: Uint8Array): Point | undefined {
    if (encoded.length !== 32) {
        return undefined;
    }
    const raw = littleEndian(encoded);
    const sign = (raw >> 255n) & 1n;
    const y = mod(raw & ((1n << 255n) - 1n));
    const yy = (y * y) % P;
    const u = mod(yy - 1n);
    const v = mod(D * yy + 1n);
    // x = u v^3 (u v^7)^((p-5)/8), then fix the root (curve25519-dalek `sqrt_ratio_i`).
    const v3 = (v * v * v) % P;
    const v7 = (v3 * v3 * v) % P;
    let x = (u * v3 % P) * pow(u * v7, (P - 5n) / 8n) % P;
    const check = (v * x % P) * x % P;
    if (check !== u) {
        if (check !== mod(-u)) {
            return undefined;
        }
        x = (x * SQRT_M1) % P;
    }
    if (sign === 1n) {
        x = mod(-x);
    }
    return { x, y, z: 1n, t: (x * y) % P };
}

/** RFC 8032 §5.1.4 doubling (a = -1). */
function double(p: Point): Point {
    const a = (p.x * p.x) % P;
    const b = (p.y * p.y) % P;
    const c = (2n * p.z * p.z) % P;
    const h = (a + b) % P;
    const s = (p.x + p.y) % P;
    const e = mod(h - s * s);
    const g = mod(a - b);
    const f = (c + g) % P;
    return { x: (e * f) % P, y: (g * h) % P, t: (e * h) % P, z: (f * g) % P };
}

/** True if `p` has small order (8·p is the identity). */
export function isSmallOrder(p: Point): boolean {
    const q = double(double(double(p)));
    return q.x === 0n && mod(q.y - q.z) === 0n;
}

/** True if `key` decodes to a point of small order (a weak public key). Undecodable keys are not "weak": they fail. */
export function isWeakKey(key: Uint8Array): boolean {
    const p = decompress(key);
    return p !== undefined && isSmallOrder(p);
}

/** DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410). */
const SPKI_PREFIX = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

/** `verify_strict`: never throws; any malformed input is a failed verification. */
export function verifyStrict(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
    if (publicKey.length !== 32 || signature.length !== 64) {
        return false;
    }
    const a = decompress(publicKey);
    if (a === undefined || isSmallOrder(a)) {
        return false;
    }
    const r = decompress(signature.subarray(0, 32));
    if (r === undefined || isSmallOrder(r)) {
        return false;
    }
    try {
        const der = new Uint8Array(SPKI_PREFIX.length + 32);
        der.set(SPKI_PREFIX, 0);
        der.set(publicKey, SPKI_PREFIX.length);
        const key = createPublicKey({ key: Buffer.from(der), format: "der", type: "spki" });
        return nodeVerify(null, message, key, signature);
    } catch {
        return false;
    }
}
