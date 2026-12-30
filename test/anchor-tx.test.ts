// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The transaction an anchor write is, built without sending it (R-029, R-088).
 *
 * RLP is checked against the specification's own vectors, the key-to-address step against a published
 * pair, and the plan against the anchor module's calldata - so a dry run that prints a transaction is
 * printing one built the same way the writer builds it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  NETWORK_PROFILES,
  addressOf,
  anchorTransactionPlan,
  encodeAnchorData,
  rlpEncode,
  signTransaction,
  unsignedPayload,
  type TransactionPlan,
} from "../src/index.js";

const RECORD = { id: "did-registration:did:seshat:abc", hash: "a".repeat(64), at: "2026-12-27T10:00:00.000Z" };

test("the RLP encoder matches the specification's own vectors", () => {
  assert.equal(rlpEncode(Buffer.alloc(0)).toString("hex"), "80");
  assert.equal(rlpEncode(Buffer.from("dog")).toString("hex"), "83646f67");
  assert.equal(rlpEncode(0n).toString("hex"), "80");
  assert.equal(rlpEncode(15n).toString("hex"), "0f");
  assert.equal(rlpEncode(1024n).toString("hex"), "820400");
  assert.equal(rlpEncode([Buffer.from("cat"), Buffer.from("dog")]).toString("hex"), "c88363617483646f67");
});

test("the two network profiles are the ones the chains answer for", () => {
  assert.equal(NETWORK_PROFILES.base.chainId, 8453);
  assert.equal(NETWORK_PROFILES["base-sepolia"].chainId, 84532);
  assert.match(NETWORK_PROFILES.base.usdc, /^0x[0-9a-fA-F]{40}$/);
  assert.match(NETWORK_PROFILES["base-sepolia"].usdc, /^0x[0-9a-fA-F]{40}$/);
  assert.notEqual(NETWORK_PROFILES.base.usdc, NETWORK_PROFILES["base-sepolia"].usdc);
  assert.notEqual(NETWORK_PROFILES.base.rpc, NETWORK_PROFILES["base-sepolia"].rpc);
});

test("a key's address is the address the chain names for it", () => {
  // The published pair for private key 0x01, compared without case: this module does not apply EIP-55's
  // checksum casing, and a hex address is the same address in either case.
  assert.equal(addressOf("0x" + "0".repeat(63) + "1").toLowerCase(), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
});

test("the plan carries the anchor's calldata, to the writer, with no value", () => {
  const from = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
  const plan = anchorTransactionPlan({ record: RECORD, chainId: 8453, nonce: 7n, gasLimit: 30_000n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1_000_000n, from });
  assert.equal(plan.data, encodeAnchorData(RECORD));
  assert.equal(plan.to, from);
  assert.equal(plan.value, 0n);
  assert.equal(plan.chainId, 8453);
  assert.throws(() => anchorTransactionPlan({ record: RECORD, chainId: 0, nonce: 0n, gasLimit: 0n, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n, from }), /chain id/);
  assert.throws(() => anchorTransactionPlan({ record: RECORD, chainId: 8453, nonce: 0n, gasLimit: 0n, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n, from: "0xnothex" }), /twenty bytes/);
});

test("the unsigned payload is an EIP-1559 transaction and signing it is deterministic", () => {
  const plan: TransactionPlan = {
    chainId: 8453,
    nonce: 0n,
    maxPriorityFeePerGas: 1_000_000n,
    maxFeePerGas: 2_000_000_000n,
    gasLimit: 30_000n,
    to: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
    value: 0n,
    data: encodeAnchorData(RECORD),
    accessList: [],
  };
  const payload = unsignedPayload(plan);
  assert.equal(payload[0], 0x02);
  const key = "0x" + "0".repeat(63) + "1";
  const first = signTransaction(plan, key);
  const second = signTransaction(plan, key);
  assert.equal(first.raw, second.raw, "the same plan and key produced different bytes");
  assert.equal(first.hash, second.hash);
  assert.match(first.raw, /^0x02[0-9a-f]+$/);

  // The signed transaction is one list of twelve fields - the payload's nine, then yParity, r and s - so its
  // bytes cannot begin with the unsigned payload, which is a nine-field list of its own. This test asserted
  // exactly that until the signer was fixed, which is the bug it was meant to catch: the bytes were checked
  // against the encoder that made them and never against the shape a node decodes. The twelve fields are
  // rebuilt here from the library's own signature and compared to what the module returned.
  const signature = Buffer.from(
    secp256k1.sign(keccak_256(payload), Buffer.from(key.slice(2), "hex"), { format: "recovered", prehash: false }),
  );
  const expected = Buffer.concat([
    Buffer.from([0x02]),
    rlpEncode([
      BigInt(plan.chainId),
      plan.nonce,
      plan.maxPriorityFeePerGas,
      plan.maxFeePerGas,
      plan.gasLimit,
      plan.to,
      plan.value,
      plan.data,
      [],
      BigInt(signature[0] as number),
      BigInt("0x" + signature.subarray(1, 33).toString("hex")),
      BigInt("0x" + signature.subarray(33, 65).toString("hex")),
    ]),
  ]);
  assert.equal(first.raw, "0x" + expected.toString("hex"), "the signed transaction is not the twelve fields of a type-2 transaction");
});
