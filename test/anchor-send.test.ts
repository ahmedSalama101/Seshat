// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Sending an anchor to a testnet, and not sending one by accident (R-088, R-029).
 *
 * No test here touches a network, a faucet or a real key: the RPC is a fake that records the calls, and the key
 * is a fixed hex string generated for the test. What they hold is the shape of the safety: dry run by default, a
 * live send that refuses without a key, and a chain id that has to match the profile.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { addressOf, sendAnchor, signTransaction, anchorTransactionPlan } from "../src/index.js";
import type { AnchorRecord } from "../src/index.js";

const RECORD: AnchorRecord = { id: "did:seshat:" + "a".repeat(64), hash: "sha3-256:" + "b".repeat(64), at: "2026-12-23T09:00:00.000Z" };

/** A key that exists only for this test, and never holds anything. */
const KEY = Buffer.from(secp256k1.utils.randomSecretKey()).toString("hex");

interface Call {
  method: string;
  params: unknown[];
}

/** A node that answers the four calls a live send makes, and records what it was asked. */
function fakeNode(overrides: { chainId?: string; nonce?: string; gasPrice?: string; sentHash?: string; error?: string } = {}) {
  const calls: Call[] = [];
  const doFetch = (async (_url: string, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as Call;
    calls.push({ method: body.method, params: body.params });
    if (overrides.error !== undefined) return { json: async () => ({ error: { message: overrides.error } }) } as Response;
    const answers: Record<string, unknown> = {
      eth_chainId: overrides.chainId ?? "0x14a34",
      eth_getTransactionCount: overrides.nonce ?? "0x7",
      eth_gasPrice: overrides.gasPrice ?? "0x3b9aca00",
      eth_sendRawTransaction: overrides.sentHash ?? "0x" + "c".repeat(64),
    };
    return { json: async () => ({ result: answers[body.method] }) } as Response;
  }) as unknown as typeof fetch;
  return { calls, doFetch };
}

test("by default nothing is sent, and without a key nothing is even signed", async () => {
  const node = fakeNode();
  const result = await sendAnchor(RECORD, { profile: "base-sepolia", fetchImpl: node.doFetch });
  assert.equal(result.sent, false);
  assert.equal(result.raw, null);
  assert.equal(node.calls.length, 0, "a dry run made a request");
  assert.match(result.reason, /no key/);
});

test("a dry run with a key produces the exact transaction a live send would, and sends nothing", async () => {
  const node = fakeNode();
  const result = await sendAnchor(RECORD, { profile: "base-sepolia", keyHex: KEY, fetchImpl: node.doFetch });
  assert.equal(result.sent, false);
  assert.equal(node.calls.length, 0, "a dry run made a request");
  assert.notEqual(result.raw, null);
  // The bytes are the signed transaction, not a sketch: the same plan signed again gives the same hash.
  const plan = anchorTransactionPlan({
    record: RECORD,
    chainId: 84532,
    nonce: 0n,
    gasLimit: 120_000n,
    maxFeePerGas: 1_000_000_000n,
    maxPriorityFeePerGas: 1_000_000n,
    from: addressOf(KEY),
  });
  assert.equal(result.hash, signTransaction(plan, KEY).hash);
  assert.equal(result.plan?.to, addressOf(KEY));
});

test("a live send without a key refuses before any request, and says which setting is missing", async () => {
  const node = fakeNode();
  await assert.rejects(() => sendAnchor(RECORD, { profile: "base-sepolia", live: true, fetchImpl: node.doFetch }), /needs a key from configuration/);
  assert.equal(node.calls.length, 0, "a refused send still asked the node something");
});

test("a live send asks the node for the chain, the nonce and the fee, and reports the node's hash", async () => {
  const node = fakeNode({ sentHash: "0x" + "d".repeat(64) });
  const result = await sendAnchor(RECORD, { profile: "base-sepolia", keyHex: KEY, live: true, fetchImpl: node.doFetch });
  assert.equal(result.sent, true);
  assert.equal(result.hash, "0x" + "d".repeat(64));
  assert.deepEqual(node.calls.map((call) => call.method), ["eth_chainId", "eth_getTransactionCount", "eth_gasPrice", "eth_sendRawTransaction"]);
  assert.equal(node.calls[1]?.params[0], addressOf(KEY));
  assert.equal(node.calls[3]?.params[0], result.raw, "the bytes sent are not the bytes reported");
});

test("an endpoint on the wrong chain is refused, and nothing is sent", async () => {
  const node = fakeNode({ chainId: "0x2105" });
  await assert.rejects(() => sendAnchor(RECORD, { profile: "base-sepolia", keyHex: KEY, live: true, fetchImpl: node.doFetch }), /chain 8453 and the profile is base-sepolia/);
  assert.deepEqual(node.calls.map((call) => call.method), ["eth_chainId"], "something was sent to a chain the profile does not name");
});

test("a node that refuses the transaction reports the node's own reason", async () => {
  const node = fakeNode({ error: "insufficient funds for gas * price + value" });
  await assert.rejects(() => sendAnchor(RECORD, { profile: "base-sepolia", keyHex: KEY, live: true, fetchImpl: node.doFetch }), /insufficient funds/);
});
