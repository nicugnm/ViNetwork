// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency TypeScript client for the ViNetwork ADR-0007 Network Management API (M5).
// Implements length-prefixed F(tag, f1, ..., fn) framing and Ed25519 Proof-of-Possession signing.

import { createHash, randomBytes, sign as cryptoSign, type KeyObject } from "node:crypto";

/** Encodes ADR-0007 §D3 length-prefixed canonical framing: tag || (u32 BE len || field)... */
export function encodeFrame(tag: string, fields: Uint8Array[]): Buffer {
  const tagBytes = Buffer.from(tag, "utf8");
  let total = tagBytes.length;
  for (const f of fields) {
    total += 4 + f.length;
  }
  const out = Buffer.allocUnsafe(total);
  let off = 0;
  tagBytes.copy(out, off);
  off += tagBytes.length;
  for (const f of fields) {
    out.writeUInt32BE(f.length, off);
    off += 4;
    Buffer.from(f.buffer, f.byteOffset, f.byteLength).copy(out, off);
    off += f.length;
  }
  return out;
}

function u64be(n: bigint): Buffer {
  const b = Buffer.allocUnsafe(8);
  b.writeBigUInt64BE(n, 0);
  return b;
}

/** Builds the canonical signing payload for an ADR-0007 §D3 PoP management request. */
export function popSigningInput(params: {
  worldId: bigint;
  sessionId: string;
  method: string;
  path: string;
  timestampS: bigint;
  nonce: string;
  body: Uint8Array;
}): Buffer {
  const bodyHash = createHash("sha256").update(params.body).digest();
  return encodeFrame("vn-mgmt-pop/1", [
    u64be(params.worldId),
    Buffer.from(params.sessionId, "utf8"),
    Buffer.from(params.method, "utf8"),
    Buffer.from(params.path, "utf8"),
    u64be(params.timestampS),
    Buffer.from(params.nonce, "utf8"),
    bodyHash,
  ]);
}

/** Signs a PoP request with an Ed25519 private key and returns base64 signature + headers. */
export function signPopHeaders(params: {
  privateKey: KeyObject;
  worldId: bigint;
  sessionId: string;
  method: string;
  path: string;
  body: Uint8Array;
  timestampS?: bigint;
  nonce?: string;
}): Record<string, string> {
  const timestampS = params.timestampS ?? BigInt(Math.floor(Date.now() / 1000));
  const nonce = params.nonce ?? randomBytes(16).toString("hex");
  const input = popSigningInput({
    worldId: params.worldId,
    sessionId: params.sessionId,
    method: params.method,
    path: params.path,
    timestampS,
    nonce,
    body: params.body,
  });
  const sig = cryptoSign(null, input, params.privateKey);
  return {
    "Vn-Mgmt-Session": params.sessionId,
    "Vn-Mgmt-Ts": timestampS.toString(),
    "Vn-Mgmt-Nonce": nonce,
    "Vn-Mgmt-Sig": sig.toString("base64"),
  };
}

export interface SseEvent {
  id: string;
  event: string;
  data: string;
}

/** Parses a `text/event-stream` response body into structured SSE events. */
export function parseSseEvents(text: string): SseEvent[] {
  const out: SseEvent[] = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    const trimmed = block.trim();
    if (!trimmed) continue;
    let id = "";
    let event = "message";
    const dataLines: string[] = [];
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith("id:")) id = line.slice(3).trim();
      else if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
    }
    out.push({ id, event, data: dataLines.join("\n") });
  }
  return out;
}

/** High-level ADR-0007 PoP client for owner admin panels and automation. */
export class MgmtApiClient {
  readonly baseUrl: string;
  readonly worldId: bigint;
  readonly sessionId: string;
  readonly privateKey: KeyObject;

  constructor(opts: {
    baseUrl: string;
    worldId: bigint;
    sessionId: string;
    privateKey: KeyObject;
  }) {
    this.baseUrl = opts.baseUrl.replace(/\/$/, "");
    this.worldId = opts.worldId;
    this.sessionId = opts.sessionId;
    this.privateKey = opts.privateKey;
  }

  async callOp<T = unknown>(op: string, args: Record<string, unknown> = {}): Promise<T> {
    const path = `/mgmt/v1/op/${op}`;
    const body = Buffer.from(JSON.stringify(args), "utf8");
    const headers = signPopHeaders({
      privateKey: this.privateKey,
      worldId: this.worldId,
      sessionId: this.sessionId,
      method: "POST",
      path,
      body,
    });
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body,
    });
    const parsed = (await resp.json()) as { ok?: boolean; result?: T; detail?: string };
    if (!resp.ok) {
      throw new Error(`mgmt op ${op} failed (${resp.status}): ${parsed.detail ?? "unknown error"}`);
    }
    return parsed.result as T;
  }

  async fetchEvents(lastEventId = 0): Promise<SseEvent[]> {
    const path = "/mgmt/v1/stream";
    const headers = signPopHeaders({
      privateKey: this.privateKey,
      worldId: this.worldId,
      sessionId: this.sessionId,
      method: "GET",
      path,
      body: new Uint8Array(),
    });
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method: "GET",
      headers: { "Last-Event-ID": String(lastEventId), ...headers },
    });
    if (!resp.ok) {
      throw new Error(`mgmt stream failed (${resp.status})`);
    }
    return parseSseEvents(await resp.text());
  }
}
