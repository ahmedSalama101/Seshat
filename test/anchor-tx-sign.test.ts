// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The signed transaction is a transaction a node can decode, and the yParity is the signature's own (R-088).
 *
 * The previous version of this signer compared its encoder to itself and never asked whether the bytes were a
 * valid EIP-1559 transaction: `@noble/curves` 2.x returns `format: "recovered"` as `[recovery, r, s]`, the code
 * read byte 64 as the recovery id, and every transaction it produced carried a yParity of whatever the last byte
 * of `s` was. A node answers that with "failed to decode signed transaction", which is what a live run against
 * Base Sepolia did.
 *
 * So this test does what a node does: it decodes the raw bytes into the twelve fields of a type-2 transaction,
 * checks each field against the plan, and recovers the signer's public key from `(r, s, yParity)` over the
 * payload hash and compares its address to the key's. Nothing here mocks the signer, and nothing assumes the
 * recovery id: it is read from the transaction and checked against the key that made it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { addressOf, anchorTransactionPlan, encodeAnchorData, signTransaction, unsignedPayload } from "../src/index.js";
import type { AnchorRecord, TransactionPlan } from "../src/index.js";

/** A key that exists only for this test. */
const KEY = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

const RECORD: AnchorRecord = { id: "did:seshat:" + "a".repeat(64), hash: "sha3-256:" + "b".repeat(64), at: "2026-12-23T09:00:00.000Z" };

function plan(): TransactionPlan {
  return anchorTransactionPlan({
    record: RECORD,
    chainId: 84532,
    nonce: 7n,
    gasLimit: 120_000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000n,
    from: addressOf(KEY),
  });
}

type RlpItem = Buffer | RlpItem[];

/** A minimal RLP reader: enough to decode a transaction, which is what a node does first. */
function rlpDecode(input: Buffer): RlpItem {
  const [item, used] = read(input, 0);
  assert.equal(used, input.length, "the transaction carries bytes after the payload a node would not decode");
  return item;
}

function read(input: Buffer, offset: number): [RlpItem, number] {
  const prefix = input[offset] as number;
  if (prefix <= 0x7f) return [input.subarray(offset, offset + 1), offset + 1];
  if (prefix <= 0xb7) {
    const length = prefix - 0x80;
    return [input.subarray(offset + 1, offset + 1 + length), offset + 1 + length];
  }
  if (prefix <= 0xbf) {
    const lengthOfLength = prefix - 0xb7;
    const length = Number(BigInt("0x" + input.subarray(offset + 1, offset + 1 + lengthOfLength).toString("hex")));
    const start = offset + 1 + lengthOfLength;
    return [input.subarray(start, start + length), start + length];
  }
  let length: number;
  let start: number;
  if (prefix <= 0xf7) {
    length = prefix - 0xc0;
    start = offset + 1;
  } else {
    const lengthOfLength = prefix - 0xf7;
    length = Number(BigInt("0x" + input.subarray(offset + 1, offset + 1 + lengthOfLength).toString("hex")));
    start = offset + 1 + lengthOfLength;
  }
  const items: RlpItem[] = [];
  let cursor = start;
  while (cursor < start + length) {
    const [item, next] = read(input, cursor);
    items.push(item);
    cursor = next;
  }
  return [items, start + length];
}

test("the raw transaction decodes as a type-2 transaction with the plan's own fields", () => {
  const thePlan = plan();
  const { raw } = signTransaction(thePlan, KEY);
  const bytes = Buffer.from(raw.replace(/^0x/, ""), "hex");
  assert.equal(bytes[0], 0x02, "the transaction is not typed as EIP-1559");

  const fields = rlpDecode(bytes.subarray(1)) as RlpItem[];
  assert.equal(fields.length, 12, `a type-2 transaction has 12 fields, this one has ${fields.length}`);
  for (const index of [8]) assert.ok(Array.isArray(fields[index]), "the access list is not a list");
  const number = (index: number): bigint => BigInt("0x" + ((fields[index] as Buffer).toString("hex") || "0"));
  assert.equal(number(0), BigInt(thePlan.chainId));
  assert.equal(number(1), thePlan.nonce);
  assert.equal(number(2), thePlan.maxPriorityFeePerGas);
  assert.equal(number(3), thePlan.maxFeePerGas);
  assert.equal(number(4), thePlan.gasLimit);
  assert.equal("0x" + (fields[5] as Buffer).toString("hex"), thePlan.to.toLowerCase());
  assert.equal(number(6), 0n);
  assert.equal("0x" + (fields[7] as Buffer).toString("hex"), encodeAnchorData(RECORD), "the calldata is not the anchor's");
  assert.equal((fields[8] as Buffer[]).length, 0, "the access list is not empty");
});

test("the yParity is the signature's own: recovering from it gives the signing key's address", () => {
  const thePlan = plan();
  const { raw, hash } = signTransaction(thePlan, KEY);
  const bytes = Buffer.from(raw.replace(/^0x/, ""), "hex");
  const fields = rlpDecode(bytes.subarray(1)) as RlpItem[];
  const yParity = (fields[9] as Buffer).length === 0 ? 0 : Number(BigInt("0x" + (fields[9] as Buffer).toString("hex")));
  assert.ok(yParity === 0 || yParity === 1, `yParity is ${yParity}, and an EIP-1559 yParity is 0 or 1`);

  const r = fields[10] as Buffer;
  const s = fields[11] as Buffer;
  const signature = secp256k1.Signature.fromBytes(Buffer.concat([r, s]), "compact").addRecoveryBit(yParity);
  const recovered = signature.recoverPublicKey(keccak_256(unsignedPayload(thePlan))).toBytes(false);
  const recoveredAddress = "0x" + Buffer.from(keccak_256(recovered.subarray(1))).subarray(12).toString("hex");
  assert.equal(recoveredAddress, addressOf(KEY), "the signature in the transaction was not made by this key over this payload");

  // And the hash the caller is given is the hash of the bytes it is given, which is what an explorer shows.
  assert.equal(hash, "0x" + Buffer.from(keccak_256(bytes)).toString("hex"));
});

test("a key that is not 32 bytes is refused rather than signed with", () => {
  assert.throws(() => signTransaction(plan(), "abcd"), /a signing key is 32 bytes/);
});
