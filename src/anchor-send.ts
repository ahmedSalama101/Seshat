// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Sending an anchor to a testnet, from a key the operator supplies, and doing nothing by default (R-088, R-029).
 *
 * `anchor-tx.ts` builds the transaction and signs it; it does not send it, because a dry run has to be able to
 * produce exactly the bytes that would be sent and stop. This module is the other half, and it is built so that
 * the accident it prevents is the expensive one:
 *
 * - **Dry run is the default.** With no `live: true`, no request leaves the process. The plan is built, and if a
 *   key is configured the transaction is signed too, so what a dry run reports is the transaction and the hash
 *   the chain would know it by - not a sketch of one.
 * - **A live send needs the key from configuration and nothing else.** There is no key file written here, no key
 *   generated, and no fallback to an environment variable the caller did not name. A live send without a key is a
 *   refusal that says which setting is missing, before any request is made.
 * - **The chain has to be the one the profile names.** The node's `eth_chainId` is compared to the profile's, so a
 *   key pointed at a testnet profile cannot quietly send to mainnet because the endpoint was wrong.
 *
 * **What it does not do.** It does not choose fees for you beyond asking the node, and it does not retry: a
 * transaction that the node rejects is reported with the node's own message. Both are the operator's decisions,
 * and a library that guessed them would be spending someone else's money on a guess.
 */

import { addressOf, anchorTransactionPlan, NETWORK_PROFILES, signTransaction, type NetworkProfile, type TransactionPlan } from "./anchor-tx.js";
import { encodeAnchorData, type AnchorRecord } from "./anchor.js";
import { PassportError } from "./issue.js";

/** What a caller configures. The key is the only secret, and it is the caller's to supply. */
export interface AnchorSendConfig {
  /** Which network: the profile names the chain id, the default endpoint and the explorer. */
  profile: keyof typeof NETWORK_PROFILES;
  /** The signing key, as hex. Absent means a dry run can describe the transaction but not sign it. */
  keyHex?: string;
  /** Send it. False unless a caller says otherwise, which is what keeps a dry run the default. */
  live?: boolean;
  /** The endpoint, when the caller has its own node. */
  rpc?: string;
  /** Overrides, when the caller knows its own numbers. Otherwise the node is asked. */
  gasLimit?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
  /** For a test: the fetch to use. Never set in production code. */
  fetchImpl?: typeof fetch;
}

export type AnchorSendResult =
  | { sent: false; dryRun: true; profile: NetworkProfile; from: string | null; plan: TransactionPlan | null; raw: string | null; hash: string | null; reason: string }
  | { sent: true; dryRun: false; profile: NetworkProfile; from: string; plan: TransactionPlan; raw: string; hash: string };

interface RpcRequest {
  method: string;
  params: unknown[];
}

/** The JSON-RPC call, with the node's own error message kept rather than replaced by a generic one. */
async function rpc(call: RpcRequest, endpoint: string, doFetch: typeof fetch): Promise<unknown> {
  const response = await doFetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...call }),
  });
  const body = (await response.json()) as { result?: unknown; error?: { message?: string } };
  if (body.error !== undefined) throw new PassportError(`${call.method} was refused by the node: ${body.error.message ?? "no reason given"}`);
  return body.result;
}

/**
 * Send one anchor, or describe the one that would be sent.
 *
 * The returned `hash` in a dry run is the transaction hash the chain would assign - `keccak256` of the signed
 * bytes - so an operator can compare it with the explorer after a live send.
 */
export async function sendAnchor(record: AnchorRecord, config: AnchorSendConfig): Promise<AnchorSendResult> {
  const profile = NETWORK_PROFILES[config.profile];
  if (profile === undefined) throw new PassportError(`no network profile named ${JSON.stringify(config.profile)}: the profiles are ${Object.keys(NETWORK_PROFILES).join(", ")}`);
  const doFetch = config.fetchImpl ?? fetch;
  const endpoint = config.rpc ?? profile.rpc;
  const from = config.keyHex === undefined ? null : addressOf(config.keyHex);

  if (config.live !== true) {
    // Dry run. A key, if there is one, signs so the bytes are the ones that would travel; nothing is sent.
    if (from === null) {
      return { sent: false, dryRun: true, profile, from: null, plan: null, raw: null, hash: null, reason: "dry run: no key is configured, so the transaction cannot be signed or sent" };
    }
    const plan = anchorTransactionPlan({
      record,
      chainId: profile.chainId,
      nonce: 0n,
      gasLimit: config.gasLimit ?? 120_000n,
      maxFeePerGas: config.maxFeePerGas ?? 1_000_000_000n,
      maxPriorityFeePerGas: config.maxPriorityFeePerGas ?? 1_000_000n,
      from,
    });
    const signed = signTransaction(plan, config.keyHex as string);
    return { sent: false, dryRun: true, profile, from, plan, raw: signed.raw, hash: signed.hash, reason: "dry run: built and signed, nothing sent. Pass live: true to send it" };
  }

  if (config.keyHex === undefined) {
    throw new PassportError("a live anchor send needs a key from configuration, and none is set", [
      "set the key in the configuration the operator supplies, or leave live unset for a dry run",
    ]);
  }

  const chainId = Number(await rpc({ method: "eth_chainId", params: [] }, endpoint, doFetch));
  if (chainId !== profile.chainId) {
    throw new PassportError(`the endpoint is chain ${chainId} and the profile is ${profile.name} (${profile.chainId}); nothing was sent`, [
      "a key pointed at the wrong endpoint would spend on the wrong chain",
    ]);
  }
  const nonce = BigInt(await rpc({ method: "eth_getTransactionCount", params: [from, "pending"] }, endpoint, doFetch) as string);
  const gasPrice = BigInt(await rpc({ method: "eth_gasPrice", params: [] }, endpoint, doFetch) as string);
  const plan = anchorTransactionPlan({
    record,
    chainId,
    nonce,
    gasLimit: config.gasLimit ?? 120_000n,
    maxFeePerGas: config.maxFeePerGas ?? gasPrice,
    maxPriorityFeePerGas: config.maxPriorityFeePerGas ?? gasPrice / 10n,
    from: from as string,
  });
  const signed = signTransaction(plan, config.keyHex);
  const returned = (await rpc({ method: "eth_sendRawTransaction", params: [signed.raw] }, endpoint, doFetch)) as string;
  return { sent: true, dryRun: false, profile, from: from as string, plan, raw: signed.raw, hash: returned };
}

/** The calldata an anchor write carries, so a caller can log what was about to be sent without re-encoding it. */
export function anchorCalldata(record: AnchorRecord): string {
  return encodeAnchorData(record);
}
