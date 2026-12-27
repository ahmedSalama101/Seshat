#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Build an anchor write, price it, print it, and send nothing.
 *
 * This is the readiness check for a network this build is prepared for but has not enabled. It reads the
 * chain for the nonce, the gas price and the gas estimate, builds the exact transaction that would be
 * sent, signs it locally so the transaction hash is real, and prints all of it - then exits without
 * calling `eth_sendRawTransaction`. Nothing leaves the machine but reads.
 *
 *   node scripts/anchor-dry-run.mjs --network base
 *   node scripts/anchor-dry-run.mjs --network base-sepolia --key-file /workspace/anchor-live.key
 *
 * Without a key file it signs nothing and prints the plan; with one it also prints the address, the raw
 * transaction's length and its hash.
 */

import { readFileSync } from "node:fs";
import { NETWORK_PROFILES, addressOf, anchorTransactionPlan, signTransaction } from "../dist/src/anchor-tx.js";
import { sha3_256Hex } from "../dist/src/canonical.js";

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const index = args.indexOf(`--${name}`);
  return index === -1 ? fallback : args[index + 1];
};

const network = flag("network", "base-sepolia");
const profile = NETWORK_PROFILES[network];
if (profile === undefined) {
  process.stderr.write(`unknown network ${network}; the profiles are ${Object.keys(NETWORK_PROFILES).join(", ")}\n`);
  process.exit(2);
}
const keyFile = flag("key-file", undefined);
const rpcUrl = flag("rpc", profile.rpc);

async function rpc(method, params) {
  const response = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = await response.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

const address = keyFile === undefined ? "0x0000000000000000000000000000000000000000" : addressOf(readFileSync(keyFile, "utf8").trim());
const record = {
  id: `did-registration:dry-run-${Date.now()}`,
  hash: sha3_256Hex(JSON.stringify({ dryRun: true, network, at: new Date().toISOString() })),
  at: new Date().toISOString(),
};

const chainId = Number(await rpc("eth_chainId", []));
const nonce = BigInt(await rpc("eth_getTransactionCount", [address, "pending"]));
const gasPrice = BigInt(await rpc("eth_gasPrice", []));
const maxPriorityFeePerGas = 1_000_000n;
const maxFeePerGas = gasPrice * 2n + maxPriorityFeePerGas;

const plan = anchorTransactionPlan({ record, chainId, nonce, gasLimit: 0n, maxFeePerGas, maxPriorityFeePerGas, from: address });
const estimate = BigInt(await rpc("eth_estimateGas", [{ from: address, to: address, data: plan.data, value: "0x0" }]).catch(() => "0x0"));
const priced = { ...plan, gasLimit: estimate === 0n ? 120_000n : estimate };

const lines = [
  `network ${profile.name} (chain id ${profile.chainId}; the endpoint answered ${chainId})`,
  `rpc ${rpcUrl}`,
  `usdc ${profile.usdc}`,
  `explorer ${profile.explorer}`,
  `from ${address}`,
  `record id ${record.id}`,
  `record hash ${record.hash}`,
  `nonce ${nonce}`,
  `gas estimate ${priced.gasLimit}`,
  `max fee per gas ${maxFeePerGas} wei`,
  `worst-case cost ${priced.gasLimit * maxFeePerGas} wei`,
  `calldata ${plan.data.length / 2 - 1} bytes`,
  `calldata hex ${plan.data}`,
];
if (keyFile !== undefined) {
  const signed = signTransaction(priced, readFileSync(keyFile, "utf8").trim());
  lines.push(`raw transaction ${signed.raw.length / 2 - 1} bytes`, `transaction hash ${signed.hash}`);
}
lines.push("nothing was sent: this run only reads the chain");
process.stdout.write(lines.join("\n") + "\n");
