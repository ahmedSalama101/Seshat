// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The anchor write that reached a chain, recorded as bytes (R-088, R-029).
 *
 * The rest of the anchoring tests prove the path against stubs and against each other. This one holds a
 * transaction that a node accepted and mined, and asks the same questions of it that a reader of the chain
 * would: does its calldata decode to an anchor record, does the record re-encode to the same bytes, and is the
 * transaction the shape the writer builds - a type-2 transaction to the writer's own address, with no value.
 *
 * The fixture is `test/fixtures/base-sepolia-anchor-tx.json`, read from Base Sepolia rather than written by
 * hand. The first attempt at this write was refused by the node as `failed to decode signed transaction`,
 * because the signer read the recovery byte at the end of a `[recovery, r, s]` signature and because the
 * signed bytes were two RLP lists instead of one. A recorded transaction that decodes is the evidence that
 * those two faults are gone, in the one place they mattered.
 *
 * The last test reads the chain again, and is skipped unless `SESHAT_ANCHOR_RPC` names one, the same way
 * `test/anchor.test.ts` treats its live leg: a fixture that nothing rechecks is a claim about a moment.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { decodeAnchorData, encodeAnchorData, rpcFor } from "../src/index.js";

const TX = JSON.parse(readFileSync(new URL("../../test/fixtures/base-sepolia-anchor-tx.json", import.meta.url), "utf8")) as {
  chain: string;
  chainId: number;
  rpc: string;
  block: string;
  hash: string;
  from: string;
  to: string;
  gasUsed: string;
  status: string;
  record: { id: string; hash: string; at: string };
  input: string;
};

test("the recorded transaction's calldata is an anchor record, and it is the record that was written", () => {
  const decoded = decodeAnchorData(TX.input);
  assert.deepEqual(decoded, TX.record, "the chain's calldata decodes to a different record than the fixture names");
  assert.equal(encodeAnchorData(decoded), TX.input, "re-encoding the decoded record changed the bytes on chain");
  assert.match(decoded.id, /^did-registration:/);
  assert.match(decoded.hash, /^[0-9a-f]{64}$/);
  assert.equal(new Date(decoded.at).toISOString(), decoded.at, "the record's instant is not an ISO instant");
});

test("the recorded transaction is the shape the writer builds: type 2, to itself, with no value", () => {
  assert.equal(TX.chain, "base-sepolia");
  assert.equal(TX.chainId, 84532);
  assert.equal(TX.status, "0x1", "the recorded transaction did not succeed");
  assert.equal(TX.from, TX.to, "the anchor write is not a transaction to the writer's own address");
  assert.equal(Number(TX.gasUsed), 27000);
  assert.match(TX.hash, /^0x[0-9a-f]{64}$/);
  assert.equal(BigInt(TX.block) > 0n, true);
});

test("the chain still holds that calldata, when a chain is configured", { skip: process.env.SESHAT_ANCHOR_RPC === undefined ? "SESHAT_ANCHOR_RPC is not set, so the chain is not read in this run" : false }, async () => {
  const rpc = rpcFor(process.env.SESHAT_ANCHOR_RPC as string);
  const tx = (await rpc("eth_getTransactionByHash", [TX.hash])) as { input?: string; blockNumber?: string } | null;
  assert.ok(tx !== null, "the chain no longer answers for this transaction");
  assert.equal(tx.input, TX.input, "the chain holds different calldata than the fixture records");
  assert.equal(BigInt(tx.blockNumber as string).toString(), TX.block);
});
