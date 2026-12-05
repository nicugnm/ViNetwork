// SPDX-License-Identifier: MIT OR Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import {
  encodeFrame,
  parseSseEvents,
  popSigningInput,
  signPopHeaders,
} from "../index.ts";

test("encodeFrame builds unambiguous length-prefixed framing", () => {
  const a = encodeFrame("vn-mgmt-pop/1", [Buffer.from("ab"), Buffer.from("c")]);
  const b = encodeFrame("vn-mgmt-pop/1", [Buffer.from("a"), Buffer.from("bc")]);
  assert.notDeepEqual(a, b);
});

test("signPopHeaders produces valid Ed25519 PoP signature over canonical input", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const body = Buffer.from('{"session":42,"reason":"test"}', "utf8");
  const headers = signPopHeaders({
    privateKey,
    worldId: 7n,
    sessionId: "sess-1",
    method: "POST",
    path: "/mgmt/v1/op/kick",
    body,
    timestampS: 1700000000n,
    nonce: "fixed-nonce",
  });
  const expectedInput = popSigningInput({
    worldId: 7n,
    sessionId: "sess-1",
    method: "POST",
    path: "/mgmt/v1/op/kick",
    timestampS: 1700000000n,
    nonce: "fixed-nonce",
    body,
  });
  const sig = Buffer.from(headers["Vn-Mgmt-Sig"]!, "base64");
  assert.equal(verify(null, expectedInput, publicKey, sig), true);
  assert.equal(headers["Vn-Mgmt-Session"], "sess-1");
  assert.equal(headers["Vn-Mgmt-Ts"], "1700000000");
  assert.equal(headers["Vn-Mgmt-Nonce"], "fixed-nonce");
});

test("parseSseEvents parses multi-event stream blocks cleanly", () => {
  const raw =
    'id: 1\nevent: audit\ndata: {"op":"kick"}\n\nid: 2\nevent: audit\ndata: {"op":"reload"}\n\n';
  const events = parseSseEvents(raw);
  assert.deepEqual(events, [
    { id: "1", event: "audit", data: '{"op":"kick"}' },
    { id: "2", event: "audit", data: '{"op":"reload"}' },
  ]);
});
