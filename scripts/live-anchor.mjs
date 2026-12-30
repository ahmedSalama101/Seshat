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
import { JsonRpcAnchor, encodeAnchorData, rpcFor } from "../dist/src/anchor.js";
import { addressOf, anchorTransactionPlan, signTransaction } from "../dist/src/index.js";
import { canonicalize, sha3_256Hex } from "../dist/src/canonical.js";

const RPC_URL = process.env.SESHAT_ANCHOR_RPC ?? "https://sepolia.base.org";
const KEY_FILE = process.env.SESHAT_ANCHOR_KEY_FILE;
const CHAIN_ID = Number(process.env.SESHAT_ANCHOR_CHAIN_ID ?? 84532);

if (KEY_FILE === undefined) {
  process.stderr.write("SESHAT_ANCHOR_KEY_FILE is not set: this writes to a chain, so it needs a signer.\n");
  process.exit(2);
}

// The library wants bytes, not the hex string: a string key is a type error in @noble/curves 2.x, and the
// address it produced from one was not the address of the key.
const secretKeyHex = readFileSync(KEY_FILE, "utf8").trim().replace(/^0x/, "");
const secretKey = Buffer.from(secretKeyHex, "hex");
if (secretKey.length !== 32) throw new Error(`${KEY_FILE} does not hold a 32-byte key`);
const address = addressOf(secretKeyHex);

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

// One signer, in the package: the script does not keep a second copy of the signature layout, which is how the
// two of them drifted from the library in the first place.
const plan = anchorTransactionPlan({
  record,
  chainId: CHAIN_ID,
  nonce: BigInt(nonce),
  gasLimit: 120_000n,
  maxFeePerGas,
  maxPriorityFeePerGas,
  from: address,
});
const { raw } = signTransaction(plan, secretKeyHex);

process.stdout.write(`address ${address}\nrecord id ${record.id}\nrecord hash ${record.hash}\n`);
const transaction = await rpc("eth_sendRawTransaction", [raw]);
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
