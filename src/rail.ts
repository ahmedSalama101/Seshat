// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The x402 rail, read from the chain rather than taken on trust (SPEC §12.7).
 *
 * A payment receipt's `external_ref` is the settlement transaction hash the facilitator returned.
 * Until now nothing in this protocol could look it up: the reference was a handle a reader took to
 * the rail itself, out of band. This module is the reader. Given a rail this verifier was configured
 * with, it fetches the transaction from a JSON-RPC endpoint of the verifier's own choosing, finds the
 * token's `Transfer` event, and compares the transfer's sender, recipient and amount against what
 * the receipt says and what the verifier's configuration says they should be.
 *
 * Three things it is careful about, because each of them is a way to be wrong:
 *
 *   - **Nothing on chain names a DID.** The chain knows addresses. Which address belongs to the
 *     payer's DID and which to the payee's is the verifier's own configuration, and that is exactly
 *     the shape of the card rule: a card is a claim, and it is `role-attested` only because the
 *     verifier holds it from its own configuration. So a mismatch names both addresses and says
 *     which one came from configuration, and the claim it supports is "the transfer this verifier
 *     accepts for this payment", never "the DID paid".
 *   - **The amount is compared in integer base units**, exactly, in both directions. A decimal
 *     string becomes base units by exact scaling, and an amount with more decimals than the token
 *     can move is refused rather than rounded: rounding here would accept a transfer that moved a
 *     different number from the one the receipt records.
 *   - **Finality is read, not assumed.** The transfer's depth is `latest - block + 1`, reported as
 *     a number, and the bar is the verifier's `minFinality`. A depth below the bar fails; a
 *     configured rail with no `minFinality` takes one block, which says "it is mined" and nothing
 *     more.
 *
 * This is a separate step from `verifyPaymentReceipt`, which stays offline and pure. Reaching a
 * network is a choice a relying party makes, and the receipt's own signatures are checked without
 * one. `verifyPaymentReceiptWithRail` runs both and folds the result into one verdict.
 */

import { CURRENCY } from "./currency.js";
import { PassportError } from "./issue.js";
// The offline verifier, under a name of its own so the wrapper below reads plainly.
import { verifyPaymentReceipt as verifyPaymentReceiptOffline } from "./payment.js";
import type { PaymentReceipt, PaymentVerdict, VerifyPaymentOptions } from "./payment.js";
import type { CheckResult } from "./verify.js";

/**
 * What this verifier knows about one rail, from its own configuration.
 *
 * Keyed by the receipt's `rail` token, so a rail the verifier did not configure is a rail it does
 * not read. The addresses are the interesting part: they are the binding the chain cannot supply.
 */
export interface RailConfig {
  /** The JSON-RPC endpoint to read. Configuration, never taken from the receipt. */
  rpc: string;
  /** The token contract whose `Transfer` event is the payment, as `0x` hex. */
  asset: string;
  /** The unit the token moves in, written as the statement writes it: `USDC`. */
  currency: string;
  /** Base units per unit: 6 for USDC. Defaults to 6. */
  decimals?: number;
  /** DID to address, from this verifier's own configuration. The chain names no DID. */
  addresses: Record<string, string>;
  /** Blocks the transfer must be buried under before this verifier counts it. Defaults to 1. */
  minFinality?: number;
}

/** One JSON-RPC call: the method, its params, and whatever the endpoint returned. */
export type JsonRpcCall = (method: string, params: unknown[]) => Promise<unknown>;

/** What the chain said about the transfer, once it has been read. */
export interface RailTransfer {
  /** The rail token the receipt names and this verifier was configured for. */
  rail: string;
  /** The transaction hash read, as the receipt wrote it. */
  transaction: string;
  /** The token whose event was found. */
  asset: string;
  /** The address the transfer came from, and the one it went to, as the chain reports them. */
  from: string;
  to: string;
  /** Base units moved, as a decimal string of an integer. */
  value: string;
  /** Base units the receipt's amount is worth, so the two can be compared without arithmetic. */
  expected: string;
  /** The block the transaction is in, and how many blocks are on top of it now. */
  block: number;
  latest: number;
  depth: number;
  /** The bar this verifier set, and the chain id the endpoint reported. */
  minFinality: number;
  chainId: number;
}

export interface RailVerdict {
  /** True only when every check below passed. */
  settled: boolean;
  checks: CheckResult[];
  /** What was read, when it was read. Null when the rail was not configured or could not be read. */
  transfer: RailTransfer | null;
  errors: string[];
}

export interface VerifyRailOptions {
  receipt: PaymentReceipt;
  /** Every rail this verifier accepts, keyed by the receipt's `rail` token. */
  rails?: Record<string, RailConfig>;
  /** How to reach the chain. Defaults to HTTP against the configured endpoint. */
  rpc?: JsonRpcCall;
  /**
   * The parties' DID documents, when the caller has them.
   *
   * Read for one purpose: to report what each DID says its own payment address is. A published
   * address never satisfies a check - a document vouching for itself is the hole this protocol
   * exists to close - but where it disagrees with the verifier's configuration that disagreement is
   * the interesting fact, and it is named rather than smoothed over.
   */
  documents?: Record<string, { service?: readonly { type?: string | string[]; serviceEndpoint?: unknown }[] }>;
}

/** The payment address a DID publishes for a rail, if it publishes one. */
export function publishedPaymentAddress(
  document: { service?: readonly { type?: string | string[]; serviceEndpoint?: unknown }[] } | undefined,
  rail: string,
): string | null {
  for (const entry of document?.service ?? []) {
    const types = Array.isArray(entry.type) ? entry.type : entry.type === undefined ? [] : [entry.type];
    if (!types.includes(PAYMENT_SERVICE_TYPE)) continue;
    const endpoint = entry.serviceEndpoint;
    if (endpoint === null || typeof endpoint !== "object" || Array.isArray(endpoint)) continue;
    const record = endpoint as Record<string, unknown>;
    if (record.rail !== rail) continue;
    const found = addressOf(record.address);
    if (found !== null) return found;
  }
  return null;
}

/** The service type a DID document uses to publish a payment address for a rail. */
export const PAYMENT_SERVICE_TYPE = "SeshatPaymentAddress";

/** `Transfer(address,address,uint256)`, the topic a token's transfers carry. */
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/** The rail token shape a receipt carries: `x402:eip155:<chain>:<token>`. */
const RAIL_TOKEN = /^[a-z][a-z0-9._:-]{0,63}$/;

/** A transaction hash: 32 bytes of hex, which is what `external_ref` must be on this rail. */
const TX_HASH = /^0x[0-9a-fA-F]{64}$/;

/** An address: 20 bytes of hex. */
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/** The same lower-case form for comparison, so case is not the difference between two addresses. */
function addressOf(value: unknown): string | null {
  return typeof value === "string" && ADDRESS.test(value) ? value.toLowerCase() : null;
}

/** A quantity as a bigint, from the hex JSON-RPC uses or a decimal string. */
function quantity(value: unknown): bigint | null {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value !== "string") return null;
  try {
    return value.startsWith("0x") || value.startsWith("0X") ? BigInt(value) : BigInt(value);
  } catch {
    return null;
  }
}

/**
 * A decimal money string as integer base units, exactly.
 *
 * Returns null when the amount has more decimal places than the token can move: 12.5000001 USDC is
 * not a transfer any USDC contract can make, and rounding it to 12.500000 would compare the receipt
 * against a number it does not say.
 */
export function toBaseUnits(amount: string, decimals: number): bigint | null {
  const match = /^(\d+)(?:\.(\d{1,6}))?$/.exec(amount);
  if (!match) return null;
  const whole = match[1] as string;
  const fraction = match[2] ?? "";
  if (fraction.length > decimals) return null;
  const padded = fraction.padEnd(decimals, "0");
  return BigInt(`${whole}${padded}`);
}

/** A base-unit integer as the decimal string a receipt writes, so a reader sees the same number. */
export function fromBaseUnits(value: bigint, decimals: number): string {
  const text = value.toString().padStart(decimals + 1, "0");
  const whole = text.slice(0, text.length - decimals);
  const fraction = text.slice(text.length - decimals);
  return decimals === 0 ? whole : `${whole}.${fraction}`;
}

/** The default reader: JSON-RPC over HTTP to the endpoint the verifier configured. */
export function httpJsonRpc(url: string, timeoutMs = 10_000): JsonRpcCall {
  return async (method, params) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`the endpoint answered HTTP ${response.status}`);
      const body = (await response.json()) as { result?: unknown; error?: { message?: string } };
      if (body.error) throw new Error(body.error.message ?? "the endpoint returned an error");
      return body.result;
    } finally {
      clearTimeout(timer);
    }
  };
}

/** The parts of a transaction receipt this module reads. */
interface TxReceiptBody {
  blockNumber?: string;
  status?: string;
  logs?: LogEntry[];
}

interface LogEntry {
  address?: string;
  topics?: string[];
  data?: string;
}

/** The `Transfer` a token emitted in this transaction, to this recipient, if there is one. */
function transferLog(logs: readonly LogEntry[], asset: string, to: string): LogEntry | null {
  for (const log of logs) {
    if (addressOf(log.address) !== asset) continue;
    const topics = log.topics ?? [];
    if (topics.length < 3) continue;
    if ((topics[0] ?? "").toLowerCase() !== TRANSFER_TOPIC) continue;
    const recipient = `0x${(topics[2] ?? "").slice(-40)}`.toLowerCase();
    if (recipient === to) return log;
  }
  return null;
}

/** Every address this transaction moved the token to, so a mismatch can say what it did find. */
function recipients(logs: readonly LogEntry[], asset: string): string[] {
  const found = new Set<string>();
  for (const log of logs) {
    if (addressOf(log.address) !== asset) continue;
    const topics = log.topics ?? [];
    if (topics.length < 3 || (topics[0] ?? "").toLowerCase() !== TRANSFER_TOPIC) continue;
    found.add(`0x${(topics[2] ?? "").slice(-40)}`.toLowerCase());
  }
  return [...found];
}

/**
 * Read one receipt's settlement from the chain and check it.
 *
 * A rail the verifier did not configure is skipped, not failed: nothing was read, and saying
 * "unverified" is the honest report. Everything else - a missing address, a wrong recipient, a
 * different amount, a depth below the bar - is a failure, because each of them means this verifier
 * cannot say the transfer it was shown is the transfer the receipt records.
 */
export async function verifyRailTransfer(options: VerifyRailOptions): Promise<RailVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const skip = (id: string, detail: string) => checks.push({ id, status: "skipped", detail });

  const statement = options.receipt?.statement;
  const rail = typeof statement?.rail === "string" ? statement.rail : "";
  const config = options.rails?.[rail];
  if (!config) {
    skip(
      "rail-settlement",
      `this verifier has no configuration for the rail ${JSON.stringify(rail)}, so nothing was read from a chain: ${JSON.stringify(statement?.external_ref ?? "")} is a handle to take to the rail out of band`,
    );
    skip("rail-finality", "no rail was read, so there is no depth to report");
    return { settled: false, checks, transfer: null, errors };
  }

  const payer = options.receipt.agreement?.terms?.client_did ?? "";
  const payee = options.receipt.agreement?.terms?.worker_did ?? "";
  const fromExpected = addressOf(config.addresses?.[payer]);
  const toExpected = addressOf(config.addresses?.[payee]);
  const decimals = config.decimals ?? 6;
  const minFinality = config.minFinality ?? 1;

  if (config.currency !== statement.currency) {
    fail(
      "rail-settlement",
      `the receipt records ${statement.amount} ${statement.currency}, and this verifier's configuration for ${rail} settles ${config.currency}: an amount in one unit is not a transfer in another, and nothing here converts`,
    );
    skip("rail-finality", "no transfer was matched, so there is no depth to report");
    return { settled: false, checks, transfer: null, errors };
  }

  const missing: string[] = [];
  if (fromExpected === null) missing.push(`the payer ${payer || "(no client in the agreement)"}`);
  if (toExpected === null) missing.push(`the payee ${payee || "(no worker in the agreement)"}`);
  if (fromExpected === null || toExpected === null) {
    fail(
      "rail-settlement",
      `this verifier's configuration for ${rail} has no address for ${missing.join(" or ")}, so there is nothing to compare the transfer against: add the address to the verifier's own configuration, which is where the binding lives because the chain names no DID`,
    );
    skip("rail-finality", "no address to look for, so nothing was read");
    return { settled: false, checks, transfer: null, errors };
  }

  const transaction = typeof statement.external_ref === "string" ? statement.external_ref : "";
  if (!TX_HASH.test(transaction)) {
    fail(
      "rail-settlement",
      `external_ref is ${JSON.stringify(transaction)}, which is not a transaction hash: on the ${rail} rail the reference is the settlement transaction the facilitator returned`,
    );
    skip("rail-finality", "there is no transaction to place in a block");
    return { settled: false, checks, transfer: null, errors };
  }
  const asset = addressOf(config.asset);
  if (asset === null) {
    fail("rail-settlement", `this verifier's configuration for ${rail} names no token contract, so there is no event to look for`);
    skip("rail-finality", "nothing was read");
    return { settled: false, checks, transfer: null, errors };
  }

  const call = options.rpc ?? httpJsonRpc(config.rpc);
  let chainId: bigint | null = null;
  let receiptBody: TxReceiptBody | null = null;
  let latest: bigint | null = null;
  try {
    chainId = quantity(await call("eth_chainId", []));
    receiptBody = (await call("eth_getTransactionReceipt", [transaction])) as TxReceiptBody | null;
    latest = quantity(await call("eth_blockNumber", []));
  } catch (error) {
    fail("rail-settlement", `the chain could not be read: ${error instanceof Error ? error.message : "?"}`);
    skip("rail-finality", "the chain could not be read, so there is no depth to report");
    return { settled: false, checks, transfer: null, errors };
  }

  // The rail token names its chain (`eip155:8453`), so an endpoint that answers for another chain is
  // the wrong endpoint, and every comparison after it would be about a different ledger.
  const named = /^x402:eip155:(\d+):/.exec(rail);
  if (named && chainId !== null && BigInt(named[1] as string) !== chainId) {
    fail(
      "rail-settlement",
      `the endpoint reports chain ${chainId.toString()} and the rail ${rail} names chain ${named[1]}: this verifier is configured to read the wrong chain`,
    );
    skip("rail-finality", "the wrong chain was read, so there is no depth to report");
    return { settled: false, checks, transfer: null, errors };
  }
  if (receiptBody === null) {
    fail("rail-settlement", `no transaction ${transaction} is on the chain this verifier reads, so the settlement the receipt names does not exist`);
    skip("rail-finality", "there is no block to count from");
    return { settled: false, checks, transfer: null, errors };
  }
  if (receiptBody.status !== undefined && quantity(receiptBody.status) !== 1n) {
    fail("rail-settlement", `transaction ${transaction} did not succeed on chain (status ${String(receiptBody.status)}), so it moved nothing`);
    skip("rail-finality", "a failed transaction has no transfer to count");
    return { settled: false, checks, transfer: null, errors };
  }

  const logs = Array.isArray(receiptBody.logs) ? receiptBody.logs : [];
  const log = transferLog(logs, asset, toExpected);
  if (log === null) {
    const found = recipients(logs, asset);
    fail(
      "rail-settlement",
      found.length === 0
        ? `transaction ${transaction} carries no ${config.currency} transfer from ${config.asset}, so it did not move the token this rail settles`
        : `transaction ${transaction} moves ${config.currency} to ${found.join(", ")}, and this verifier's configuration says the payee ${payee} is ${toExpected}: the recipient in this message comes from this verifier's configuration, not from the receipt`,
    );
    skip("rail-finality", "no transfer to this verifier's payee was found, so there is no depth to report");
    return { settled: false, checks, transfer: null, errors };
  }

  const topics = log.topics ?? [];
  const from = `0x${(topics[1] ?? "").slice(-40)}`.toLowerCase();
  const to = `0x${(topics[2] ?? "").slice(-40)}`.toLowerCase();
  const value = quantity(log.data ?? "0x0") ?? 0n;
  const expected = toBaseUnits(statement.amount, decimals);

  if (expected === null) {
    fail(
      "rail-settlement",
      `the receipt records ${statement.amount} ${statement.currency}, which is more decimal places than ${config.currency} can move (${decimals}), so no transfer can be worth exactly that: a comparison here would be against a number the receipt does not say`,
    );
  } else if (from !== fromExpected) {
    fail(
      "rail-settlement",
      `the transfer came from ${from}, and this verifier's configuration says the payer ${payer} is ${fromExpected}: the sender in this message comes from this verifier's configuration, not from the receipt, and the chain does not name a DID`,
    );
  } else if (value !== expected) {
    fail(
      "rail-settlement",
      `the transfer moved ${fromBaseUnits(value, decimals)} ${config.currency} (${value.toString()} base units) and the receipt records ${statement.amount} (${expected.toString()} base units): the two are compared exactly, and nothing here converts or rounds`,
    );
  } else {
    pass(
      "rail-settlement",
      `transaction ${transaction} moved ${fromBaseUnits(value, decimals)} ${config.currency} from ${from} to ${to}, which is the payer and payee this verifier's configuration binds to ${payer} and ${payee}`,
    );
  }

  // What each DID publishes about its own address, reported and never used: a document that could
  // satisfy the check would be the passport vouching for itself. Where it disagrees with this
  // verifier's configuration, the disagreement is the fact worth naming.
  if (options.documents) {
    const disagreements: string[] = [];
    const claims: string[] = [];
    for (const [did, configured] of [[payer, fromExpected], [payee, toExpected]] as const) {
      const published = publishedPaymentAddress(options.documents[did], rail);
      if (published === null) continue;
      claims.push(`${did} publishes ${published}`);
      if (published !== configured) {
        disagreements.push(
          `the passport of ${did} publishes ${published} for ${rail}, and this verifier's configuration holds ${configured}: the transfer was checked against the address this verifier holds, which is the one that counts here`,
        );
      }
    }
    if (disagreements.length > 0) {
      fail("rail-binding", disagreements.join("; "));
    } else if (claims.length > 0) {
      pass("rail-binding", `${claims.join("; ")}, which is what this verifier's configuration holds too`);
    } else {
      skip("rail-binding", "neither party's document publishes an address for this rail, so there is nothing to compare");
    }
  }

  const block = quantity(receiptBody.blockNumber ?? "0x0") ?? 0n;
  const depth = latest === null ? 0n : latest - block + 1n;
  const transfer: RailTransfer = {
    rail,
    transaction,
    asset,
    from,
    to,
    value: value.toString(),
    expected: (expected ?? 0n).toString(),
    block: Number(block),
    latest: latest === null ? 0 : Number(latest),
    depth: Number(depth),
    minFinality,
    chainId: chainId === null ? 0 : Number(chainId),
  };
  if (depth < BigInt(minFinality)) {
    fail(
      "rail-finality",
      `the transfer is ${depth.toString()} block(s) deep and this verifier requires ${minFinality}: it is not final enough to count yet, and a reorg could still take it away`,
    );
  } else {
    pass(
      "rail-finality",
      `the transfer is ${depth.toString()} block(s) deep in block ${block.toString()} (latest ${latest === null ? "?" : latest.toString()}), and this verifier requires ${minFinality}`,
    );
  }
  return { settled: checks.every((check) => check.status !== "fail"), checks, transfer, errors };
}

/**
 * Verify a receipt offline and then, if the verifier configured the rail it names, read the chain.
 *
 * One verdict, so a caller cannot read the signatures and forget the settlement. A rail check that
 * fails makes the whole verdict invalid: a receipt whose transfer this verifier cannot find is not
 * a payment it can count, whatever its signatures say.
 */
export async function verifyPaymentReceiptWithRail(
  options: VerifyPaymentOptions & {
    rails?: Record<string, RailConfig>;
    rpc?: JsonRpcCall;
    documents?: VerifyRailOptions["documents"];
  },
): Promise<PaymentVerdict> {
  const verdict = await verifyPaymentReceiptOffline(options);
  const railVerdict = await verifyRailTransfer({
    receipt: options.receipt,
    ...(options.rails ? { rails: options.rails } : {}),
    ...(options.rpc ? { rpc: options.rpc } : {}),
    ...(options.documents ? { documents: options.documents } : {}),
  });
  const checks = [...verdict.checks, ...railVerdict.checks];
  const valid = checks.every((check) => check.status !== "fail");
  if (!valid) {
    // A receipt this verifier cannot tie to a transfer reads no state, exactly as an invalid one does.
    return {
      ...verdict,
      checks,
      valid,
      railTransfer: railVerdict.transfer,
      errors: [...verdict.errors, ...railVerdict.errors],
      state: null,
      trust: null,
      settled: false,
      settledBy: null,
    };
  }
  // A rail this verifier was configured with spoke, and the payment rule (§12.6) already covers what
  // that is worth: the record's state is a shared fact when both parties signed **or when a rail this
  // verifier was configured with spoke**. A chain read is that rail speaking - this verifier asked it
  // and got an answer it could check - so the record settles with `settledBy: "rail"`, and trust stays
  // where the binding puts it: `role-attested`, never higher, because which address belongs to which
  // DID is this verifier's own claim and the chain does not name a DID.
  const spoke =
    railVerdict.transfer !== null &&
    railVerdict.checks.some((check) => check.id === "rail-settlement" && check.status === "pass") &&
    railVerdict.checks.every((check) => check.status !== "fail");
  return {
    ...verdict,
    checks,
    valid,
    railTransfer: railVerdict.transfer,
    errors: [...verdict.errors, ...railVerdict.errors],
    ...(spoke ? { settled: true, settledBy: "rail", trust: "role-attested" } : {}),
  };
}

/**
 * Read a rail configuration file into the map a verifier uses.
 *
 * The file is configuration, so a malformed one is an error rather than a skip: a verifier that
 * quietly ignored a typo in `addresses` would report "no address configured" about a rail it meant
 * to check. Accepts either the map itself or `{ "rails": { ... } }`.
 */
export function parseRailConfigs(value: unknown): Record<string, RailConfig> {
  const issues: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new PassportError("a rail configuration must be a JSON object keyed by rail token", [
      "the file is not an object",
    ]);
  }
  const wrapper = value as Record<string, unknown>;
  const entries = wrapper.rails !== undefined && typeof wrapper.rails === "object" && !Array.isArray(wrapper.rails)
    ? (wrapper.rails as Record<string, unknown>)
    : wrapper;
  const configs: Record<string, RailConfig> = {};
  for (const [token, raw] of Object.entries(entries)) {
    const at = `rails.${token}`;
    if (!RAIL_TOKEN.test(token)) {
      issues.push(`${at} is not a rail token such as "x402:eip155:8453:usdc"`);
      continue;
    }
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      issues.push(`${at} must be an object`);
      continue;
    }
    const entry = raw as Record<string, unknown>;
    if (typeof entry.rpc !== "string" || !/^https?:\/\//.test(entry.rpc)) {
      issues.push(`${at}.rpc must be an http(s) JSON-RPC endpoint`);
    }
    if (addressOf(entry.asset) === null) issues.push(`${at}.asset must be a 20-byte 0x address`);
    if (!CURRENCY.test(typeof entry.currency === "string" ? entry.currency : "")) {
      issues.push(`${at}.currency must be a unit name such as "USDC"`);
    }
    const decimals = entry.decimals;
    if (decimals !== undefined && (typeof decimals !== "number" || !Number.isInteger(decimals) || decimals < 0 || decimals > 18)) {
      issues.push(`${at}.decimals must be an integer between 0 and 18`);
    }
    const minFinality = entry.minFinality;
    if (minFinality !== undefined && (typeof minFinality !== "number" || !Number.isInteger(minFinality) || minFinality < 0)) {
      issues.push(`${at}.minFinality must be a non-negative integer`);
    }
    if (entry.addresses === null || typeof entry.addresses !== "object" || Array.isArray(entry.addresses)) {
      issues.push(`${at}.addresses must be an object mapping a DID to an address`);
    } else {
      for (const [did, value] of Object.entries(entry.addresses as Record<string, unknown>)) {
        if (addressOf(value) === null) issues.push(`${at}.addresses["${did}"] must be a 20-byte 0x address`);
      }
    }
    for (const key of Object.keys(entry)) {
      if (!["rpc", "asset", "currency", "decimals", "addresses", "minFinality"].includes(key)) {
        issues.push(`${at}.${key} is not a member of a rail configuration`);
      }
    }
    configs[token] = {
      rpc: entry.rpc as string,
      asset: entry.asset as string,
      currency: entry.currency as string,
      ...(decimals !== undefined ? { decimals: decimals as number } : {}),
      addresses: (entry.addresses ?? {}) as Record<string, string>,
      ...(minFinality !== undefined ? { minFinality: minFinality as number } : {}),
    };
  }
  if (issues.length > 0) throw new PassportError("the rail configuration is malformed", issues);
  return configs;
}
