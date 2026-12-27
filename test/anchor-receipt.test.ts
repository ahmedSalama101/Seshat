// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A transaction that carries the right bytes is not yet an anchor (R-029, R-088).
 *
 * The review's finding: `read` fetched the transaction and `verify` compared the hash, so a transaction
 * still waiting in the mempool, one that ran and reverted, or one buried under a single block all read as
 * "the chain holds X". The tests below build the honest transaction first, then change one thing about it
 * and require a refusal that names that one thing, with the honest one passing in the same test so the
 * refusal cannot be about the fixture.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { JsonRpcAnchor, decodeAnchorData, encodeAnchorData, type AnchorRecord } from "../src/index.js";

const RECORD: AnchorRecord = { id: "did-registration:did:seshat:abc", hash: "a".repeat(64), at: "2026-12-27T10:00:00.000Z" };
const OTHER_RECORD: AnchorRecord = { id: "did-registration:did:seshat:someone-else", hash: "a".repeat(64), at: "2026-12-27T10:00:00.000Z" };
const TX = "0x" + "7".repeat(64);
const FROM = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
const TO = "0x00000000000000000000000000000000000000AA";
const HEAD = "0x100";

/** A chain that answers what a test tells it to, so each fact can be changed on its own. */
function chainOf(facts: {
  input?: string;
  status?: string | null;
  blockNumber?: string | null;
  from?: string;
  to?: string;
  chainId?: string;
  head?: string;
}) {
  return async (method: string, params: unknown[]): Promise<unknown> => {
    const hash = String((params as string[])[0]);
    if (method === "eth_getTransactionByHash") {
      if (facts.input === undefined) return null;
      return { hash, input: facts.input, from: facts.from ?? FROM, to: facts.to ?? TO, chainId: facts.chainId ?? "0x14a34" };
    }
    if (method === "eth_getTransactionReceipt") {
      if (facts.status === null || facts.blockNumber === null) return null;
      return { transactionHash: hash, status: facts.status ?? "0x1", blockNumber: facts.blockNumber ?? HEAD };
    }
    if (method === "eth_blockNumber") return facts.head ?? HEAD;
    throw new Error(`the chain does not answer ${method}`);
  };
}

function anchorOver(facts: Parameters<typeof chainOf>[0], options: { minConfirmations?: number; expect?: { from?: string; to?: string; chainId?: number } } = {}) {
  const index = new Map<string, string>();
  return {
    anchor: new JsonRpcAnchor({ rpc: chainOf(facts), chain: "base-sepolia", index, send: async () => TX, ...options }),
    index,
  };
}

test("a successful, buried transaction verifies, and says how many blocks are on top of it", async () => {
  const { anchor, index } = anchorOver({ input: encodeAnchorData(RECORD), blockNumber: "0x100", head: "0x102" });
  await anchor.write(RECORD);
  assert.equal(index.get(RECORD.id), TX);
  const reading = await anchor.read(RECORD.id);
  assert.equal(reading.status, "0x1");
  assert.equal(reading.confirmations, 3);
  assert.equal(reading.recordId, RECORD.id);
  const verdict = await anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(verdict.matches, true, verdict.reason);
  assert.match(verdict.reason, /the chain holds/);
});

test("a transaction that reverted is refused, and the reason says it did not succeed", async () => {
  const { anchor } = anchorOver({ input: encodeAnchorData(RECORD), status: "0x0" });
  await anchor.write(RECORD);
  const verdict = await anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(verdict.matches, false, "a reverted transaction was read as the chain holding the value");
  assert.match(verdict.reason, /did not succeed \(status 0x0\)/);
});

test("a transaction still waiting for its receipt is refused, not read as held", async () => {
  const { anchor } = anchorOver({ input: encodeAnchorData(RECORD), status: null });
  await anchor.write(RECORD);
  const verdict = await anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(verdict.matches, false, "a pending transaction was read as the chain holding the value");
  assert.match(verdict.reason, /no receipt for it, so it is still waiting/);
});

test("a transaction one block deep is refused when two confirmations are required", async () => {
  const { anchor } = anchorOver({ input: encodeAnchorData(RECORD), blockNumber: "0x100", head: "0x100" }, { minConfirmations: 2 });
  await anchor.write(RECORD);
  const shallow = await anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(shallow.matches, false, "one confirmation passed a two-confirmation rule");
  assert.match(shallow.reason, /it has 1 confirmation\(s\) and 2 are required/);

  // The same chain two blocks later is held, so the refusal was about the depth and nothing else.
  const deeper = anchorOver({ input: encodeAnchorData(RECORD), blockNumber: "0x100", head: "0x101" }, { minConfirmations: 2 });
  await deeper.anchor.write(RECORD);
  assert.equal((await deeper.anchor.verify(RECORD.id, RECORD.hash)).matches, true);
});

test("a transaction whose calldata names another identifier is refused, and both identifiers are named", async () => {
  // The hash matches, the receipt is good, and the record inside is somebody else's.
  const { anchor } = anchorOver({ input: encodeAnchorData(OTHER_RECORD) });
  await anchor.write(RECORD);
  const verdict = await anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(verdict.matches, false, "a transaction carrying another identifier's record was read as this one's");
  assert.match(verdict.reason, new RegExp(`the record in its calldata is for ${OTHER_RECORD.id}, and this is ${RECORD.id}`));
  // And the record it does name is not a match for this identifier either.
  assert.equal(decodeAnchorData(encodeAnchorData(OTHER_RECORD)).id, OTHER_RECORD.id);
});

test("when the operator declares its own addresses, a transaction from somebody else is refused", async () => {
  const facts = { input: encodeAnchorData(RECORD), from: "0x" + "1".repeat(40), to: "0x" + "2".repeat(40), chainId: "0x1" };
  const { anchor } = anchorOver(facts, { expect: { from: FROM, to: TO, chainId: 84532 } });
  await anchor.write(RECORD);
  const verdict = await anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(verdict.matches, false, "a transaction from another sender and another chain passed");
  assert.match(verdict.reason, /it was sent by/);
  assert.match(verdict.reason, /it was sent to/);
  assert.match(verdict.reason, /it is on chain 0x1/);

  // The honest transaction against the same declarations passes.
  const honest = anchorOver({ input: encodeAnchorData(RECORD) }, { expect: { from: FROM, to: TO, chainId: 84532 } });
  await honest.anchor.write(RECORD);
  const ok = await honest.anchor.verify(RECORD.id, RECORD.hash);
  assert.equal(ok.matches, true, ok.reason);
});
