#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The live leg of the anchor: one write to a real chain, then the read that proves it.
 *
 * This is not a test and not part of CI: a write costs testnet gas, so it runs when somebody runs it. It
 * builds the calldata with the same `encodeAnchorData` the package uses, signs an EIP-1559 transaction
 * with a key from a file, sends it, waits for the receipt, prints the transaction and the block, and then
 * **reads the record back from the chain** and verifies that what is held is what was written. A mismatch
 * exits non-zero.
 *
 *   SESHAT_ANCHOR_RPC=https://sepolia.base.org \
 *   SESHAT_ANCHOR_KEY_FILE=/workspace/anchor-live.key \
 *   node scripts/live-anchor.mjs
 *
 * What it needs: an address with a little Base Sepolia ETH. No contract, no account.
 */

import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { JsonRpcAnchor, encodeAnchorData, rpcFor } from "../dist/src/anchor.js";
import { canonicalize, sha3_256Hex } from "../dist/src/canonical.js";

const RPC_URL = process.env.SESHAT_ANCHOR_RPC ?? "https://sepolia.base.org";
const KEY_FILE = process.env.SESHAT_ANCHOR_KEY_FILE;
const CHAIN_ID = Number(process.env.SESHAT_ANCHOR_CHAIN_ID ?? 84532);

if (KEY_FILE === undefined) {
  process.stderr.write("SESHAT_ANCHOR_KEY_FILE is not set: this writes to a chain, so it needs a signer.\n");
  process.exit(2);
}

const secretKey = readFileSync(KEY_FILE, "utf8").trim().replace(/^0x/, "");
const address = "0x" + Buffer.from(keccak_256(secp256k1.getPublicKey(secretKey, false).subarray(1))).subarray(12).toString("hex");

function bytesOf(value) {
  if (typeof value === "string") return Buffer.from(value.replace(/^0x/, ""), "hex");
  if (Buffer.isBuffer(value)) return value;
  if (value === 0n || value === 0) return Buffer.alloc(0);
  let hex = BigInt(value).toString(16);
  if (hex.length % 2 === 1) hex = "0" + hex;
  return Buffer.from(hex, "hex");
}

function lengthPrefix(length, offset) {
  if (length < 56) return Buffer.from([offset + length]);
  const lengthBytes = bytesOf(BigInt(length));
  return Buffer.concat([Buffer.from([offset + 55 + lengthBytes.length]), lengthBytes]);
}

function rlp(item) {
  if (Array.isArray(item)) {
    const body = Buffer.concat(item.map((entry) => rlp(entry)));
    return Buffer.concat([lengthPrefix(body.length, 0xc0), body]);
  }
  const bytes = bytesOf(item);
  if (bytes.length === 1 && bytes[0] < 0x80) return bytes;
  return Buffer.concat([lengthPrefix(bytes.length, 0x80), bytes]);
}

async function rpc(method, params) {
  const response = await fetch(RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = await response.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

const record = {
  id: process.env.SESHAT_ANCHOR_ID ?? `did-registration:live-${Date.now()}`,
  hash: sha3_256Hex(canonicalize({ live: new Date().toISOString(), address })),
  at: new Date().toISOString(),
};
const data = encodeAnchorData(record);

const [nonce, gasPrice] = await Promise.all([rpc("eth_getTransactionCount", [address, "pending"]), rpc("eth_gasPrice", [])]);
const maxPriorityFeePerGas = 1_000_000n;
const maxFeePerGas = BigInt(gasPrice) * 2n + maxPriorityFeePerGas;

const payload = Buffer.concat([
  Buffer.from([0x02]),
  rlp([BigInt(CHAIN_ID), BigInt(nonce), maxPriorityFeePerGas, maxFeePerGas, 120_000n, address, 0n, data, []]),
]);
const signature = Buffer.from(secp256k1.sign(keccak_256(payload), secretKey, { format: "recovered", prehash: false }));
const raw = Buffer.concat([
  payload,
  rlp([BigInt(signature[64]), BigInt("0x" + signature.subarray(0, 32).toString("hex")), BigInt("0x" + signature.subarray(32, 64).toString("hex"))]),
]);

process.stdout.write(`address ${address}\nrecord id ${record.id}\nrecord hash ${record.hash}\n`);
const transaction = await rpc("eth_sendRawTransaction", ["0x" + raw.toString("hex")]);
process.stdout.write(`transaction ${transaction}\n`);

let receipt = null;
for (let attempt = 0; attempt < 40 && receipt === null; attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 3_000));
  receipt = await rpc("eth_getTransactionReceipt", [transaction]);
}
if (receipt === null) {
  process.stderr.write("the transaction was sent and no receipt arrived within two minutes\n");
  process.exit(1);
}
process.stdout.write(`block ${receipt.blockNumber} status ${receipt.status}\n`);
if (receipt.status !== "0x1") {
  process.stderr.write("the transaction reverted\n");
  process.exit(1);
}

const anchor = new JsonRpcAnchor({
  rpc: rpcFor(RPC_URL),
  chain: "base-sepolia",
  send: async () => transaction,
  index: new Map([[record.id, transaction]]),
});
const verdict = await anchor.verify(record.id, record.hash);
process.stdout.write(`verify ${verdict.matches ? "MATCH" : "MISMATCH"} - ${verdict.reason}\n`);
process.stdout.write(`explorer https://base-sepolia.blockscout.com/tx/${transaction}\n`);
process.exit(verdict.matches ? 0 : 1);
