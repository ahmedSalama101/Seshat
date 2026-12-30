// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The transaction an anchor write is, built without sending it (R-029, R-088).
 *
 * The anchor module says what to write; this says how it travels. It is separate because a dry run has to
 * be able to build exactly the bytes that would be sent, print them, and stop - and a function that both
 * builds and sends cannot do that.
 *
 * Two profiles, and switching between them is configuration rather than code: Base Sepolia (84532, the
 * testnet this build's live leg targets) and Base (8453). The USDC addresses are the ones the chains
 * themselves answer for: `symbol()` returns "USDC" and `decimals()` returns 6 on both, checked against
 * each network rather than copied from a list.
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { encodeAnchorData, type AnchorRecord } from "./anchor.js";
import { PassportError } from "./issue.js";

export interface NetworkProfile {
  name: string;
  chainId: number;
  /** A public endpoint. A caller with its own node passes its own. */
  rpc: string;
  /** The USDC contract on this network, as the chain answers for it. */
  usdc: string;
  explorer: string;
}

export const NETWORK_PROFILES: Record<"base-sepolia" | "base", NetworkProfile> = {
  "base-sepolia": {
    name: "base-sepolia",
    chainId: 84532,
    rpc: "https://sepolia.base.org",
    usdc: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    explorer: "https://base-sepolia.blockscout.com",
  },
  base: {
    name: "base",
    chainId: 8453,
    rpc: "https://mainnet.base.org",
    usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    explorer: "https://basescan.org",
  },
};

/** A transaction ready to be signed: everything except the signature. */
export interface TransactionPlan {
  chainId: number;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  to: string;
  value: bigint;
  data: string;
  accessList: readonly unknown[];
}

function bytesOf(value: string | Buffer | bigint | number): Buffer {
  if (typeof value === "string") return Buffer.from(value.replace(/^0x/, ""), "hex");
  if (Buffer.isBuffer(value)) return value;
  if (value === 0n || value === 0) return Buffer.alloc(0);
  let hex = BigInt(value).toString(16);
  if (hex.length % 2 === 1) hex = "0" + hex;
  return Buffer.from(hex, "hex");
}

function lengthPrefix(length: number, offset: number): Buffer {
  if (length < 56) return Buffer.from([offset + length]);
  const lengthBytes = bytesOf(BigInt(length));
  return Buffer.concat([Buffer.from([offset + 55 + lengthBytes.length]), lengthBytes]);
}

/** RLP, which is how an Ethereum transaction says its fields in order. */
export function rlpEncode(item: string | Buffer | bigint | number | readonly unknown[]): Buffer {
  if (Array.isArray(item)) {
    const body = Buffer.concat(item.map((entry) => rlpEncode(entry as never)));
    return Buffer.concat([lengthPrefix(body.length, 0xc0), body]);
  }
  const bytes = bytesOf(item as string | Buffer | bigint | number);
  if (bytes.length === 1 && (bytes[0] as number) < 0x80) return bytes;
  return Buffer.concat([lengthPrefix(bytes.length, 0x80), bytes]);
}

/** The nine fields of a type-2 transaction, in the order the type fixes. */
function transactionFields(plan: TransactionPlan): readonly unknown[] {
  return [
    BigInt(plan.chainId),
    plan.nonce,
    plan.maxPriorityFeePerGas,
    plan.maxFeePerGas,
    plan.gasLimit,
    plan.to,
    plan.value,
    plan.data,
    [...plan.accessList],
  ];
}

/** The unsigned EIP-1559 payload: `0x02` and the RLP of the fields, which is what gets hashed. */
export function unsignedPayload(plan: TransactionPlan): Buffer {
  return Buffer.concat([Buffer.from([0x02]), rlpEncode(transactionFields(plan))]);
}

/**
 * Sign it, and hand back the raw transaction and the hash the chain will know it by.
 *
 * The signature's layout is the library's, not ours: `@noble/curves` 2.x returns `format: "recovered"` as
 * `[recovery, r, s]` - 65 bytes with the recovery byte **first**. Reading byte 64 as the recovery id, which is
 * what this did, produced a yParity of whatever the last byte of `s` happened to be and an `r` shifted by one
 * byte, and a node answers that with "failed to decode signed transaction". The recovery byte is checked to be
 * 0 or 1 before it is used, so a future layout change is a refusal here rather than a transaction a node
 * rejects.
 */
export function signTransaction(plan: TransactionPlan, secretKeyHex: string): { raw: string; hash: string } {
  const secretKey = Buffer.from(secretKeyHex.trim().replace(/^0x/, ""), "hex");
  if (secretKey.length !== 32) throw new PassportError(`a signing key is 32 bytes, got ${secretKey.length}`);
  const payload = unsignedPayload(plan);
  const signature = Buffer.from(secp256k1.sign(keccak_256(payload), secretKey, { format: "recovered", prehash: false }));
  if (signature.length !== 65) {
    throw new PassportError(`the signer returned ${signature.length} bytes for a recovered signature, and this code reads 65: [recovery, r, s]`);
  }
  const recovery = signature[0] as number;
  if (recovery !== 0 && recovery !== 1) {
    throw new PassportError(`the signature's recovery byte is ${recovery}, and an EIP-1559 yParity is 0 or 1`, [
      "the library's recovered format puts the recovery byte first; a different layout would make every yParity garbage",
    ]);
  }
  // The signed transaction is one list of twelve fields, not the payload list followed by a second one: the
  // signature extends the fields the payload hashed, so the whole thing is re-encoded around them.
  const raw = Buffer.concat([
    Buffer.from([0x02]),
    rlpEncode([
      ...transactionFields(plan),
      BigInt(recovery),
      BigInt("0x" + signature.subarray(1, 33).toString("hex")),
      BigInt("0x" + signature.subarray(33, 65).toString("hex")),
    ]),
  ]);
  return { raw: "0x" + raw.toString("hex"), hash: "0x" + Buffer.from(keccak_256(raw)).toString("hex") };
}

/** The address a key controls, as the chain names it. */
export function addressOf(secretKeyHex: string): string {
  const secretKey = Buffer.from(secretKeyHex.trim().replace(/^0x/, ""), "hex");
  const publicKey = secp256k1.getPublicKey(secretKey, false);
  return "0x" + Buffer.from(keccak_256(publicKey.subarray(1))).subarray(12).toString("hex");
}

/** The plan for an anchor write: the record's calldata, to the writer's own address, with no value. */
export function anchorTransactionPlan(options: {
  record: AnchorRecord;
  chainId: number;
  nonce: bigint;
  gasLimit: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  from: string;
}): TransactionPlan {
  if (!Number.isInteger(options.chainId) || options.chainId <= 0) {
    throw new PassportError(`a chain id is a positive integer, got ${JSON.stringify(options.chainId)}`);
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(options.from)) {
    throw new PassportError(`an address is twenty bytes of hex, got ${JSON.stringify(options.from)}`);
  }
  return {
    chainId: options.chainId,
    nonce: options.nonce,
    maxPriorityFeePerGas: options.maxPriorityFeePerGas,
    maxFeePerGas: options.maxFeePerGas,
    gasLimit: options.gasLimit,
    to: options.from,
    value: 0n,
    data: encodeAnchorData(options.record),
    accessList: [],
  };
}
