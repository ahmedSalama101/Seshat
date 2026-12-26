// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Ownership of the asset, and the asset's value (R-087).
 *
 * The passport is two things at once, and the papers were read as if it were one: an identity, which
 * is the agent's for life, and an asset, which can be sold. Ahmed's reading, recorded in §12.28, is that **the identity is fixed and the asset moves**. So:
 *
 *   - C1, the DID and the keys do not change when ownership does. Nothing here rewrites a DID, and a
 *     transfer that names a different `did` from the passport's is refused rather than carried.
 *   - What moves is `owner_did` in C1, and it moves only with two signatures: the current owner
 *     authorises the sale and the buyer accepts it. One signature is a claim about somebody else's
 *     property.
 *   - The record is hash-chained. `previous_record_hash` names the record before it, so a reader
 *     holding the history can answer "who owned this passport when" and can tell a rewritten history
 *     from the real one.
 *   - The transfer carries a price and the asset's value at the moment of transfer. The value is a
 *     computed claim with its inputs named, not a number somebody typed.
 *
 * **A transfer moves no trust.** Strength, claims, reputation and porting stay with the agent, because
 * they are facts about what it did, not about who owns it. That is a test, not a promise
 * (`test/ownership.test.ts`), and it is why nothing in this module touches a layer credential.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { keyIdFor } from "./didseshat.js";
import { PassportError } from "./issue.js";

/** The record's `typ`, so a JWS for something else cannot be passed off as a transfer. */
export const OWNERSHIP_TRANSFER_TYP = "seshat-ownership-transfer+jws";

/** A money amount as the rest of this protocol states one: a decimal string and a currency. */
export interface TransferPrice {
  amount: string;
  currency: string;
}

/**
 * What the asset was worth when it moved. `basis` names the inputs the number came from, because a
 * value nobody can recompute is a price tag with a signature on it.
 */
export interface AssetValue {
  /** The value in `currency`, as a decimal string. */
  amount: string;
  currency: string;
  /** When it was computed, RFC 3339. */
  computed_at: string;
  /** The inputs, named: which facts went in and what each contributed. */
  basis: string;
}

/** What a transfer states. Both parties sign these same bytes. */
export interface OwnershipTransferClaims {
  /** The agent's DID. Fixed for life: a transfer never changes it. */
  did: string;
  /** The owner leaving. */
  from: string;
  /** The owner arriving. */
  to: string;
  /** When the transfer was agreed, RFC 3339. */
  iat: string;
  /** What the buyer paid, or null when the transfer is not a sale. */
  price: TransferPrice | null;
  /** The asset's value at the transfer, or null when the seller did not state one. */
  asset_value: AssetValue | null;
  /** The record before this one in this passport's history, or null for the first. */
  previous_record_hash: string | null;
}

/** The two signatures over one set of claims. */
export interface OwnershipTransfer {
  /** Signed by the owner leaving. */
  authorisation: string;
  /** Signed by the owner arriving. */
  acceptance: string;
  /** SHA3-256 of the canonical claims: what the next record's `previous_record_hash` names. */
  record_hash: string;
}

export interface SigningParty {
  did: string;
  keyId: string;
  privateKeyJwk: Record<string, unknown>;
}

export interface IssueOwnershipTransferOptions {
  /** The passport's DID, which the transfer may not change. */
  did: string;
  /** The owner recorded on the passport now. */
  currentOwner: string;
  /** The owner arriving. */
  newOwner: string;
  seller: SigningParty;
  buyer: SigningParty;
  now: Date;
  price?: TransferPrice | null;
  assetValue?: AssetValue | null;
  /** The `record_hash` of the last transfer for this DID, or null when this is the first. */
  previousRecordHash?: string | null;
}

/** SHA3-256 of a transfer's claims, as the next record's `previous_record_hash`. */
export function transferRecordHash(claims: OwnershipTransferClaims): string {
  return sha3_256Hex(canonicalize(claims));
}

async function signClaims(claims: OwnershipTransferClaims, party: SigningParty): Promise<string> {
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: OWNERSHIP_TRANSFER_TYP, kid: keyIdFor(party.did, party.keyId) })
    .sign(party.privateKeyJwk);
}

/**
 * Authorise and accept one transfer.
 *
 * The seller's DID must be the owner the passport records, and the buyer must not already be it: a
 * transfer from an owner who does not own the passport is a statement about somebody else's property.
 */
export async function issueOwnershipTransfer(options: IssueOwnershipTransferOptions): Promise<OwnershipTransfer> {
  if (options.seller.did !== options.currentOwner) {
    throw new PassportError(
      `the passport records ${options.currentOwner} as its owner, and this transfer is authorised by ${options.seller.did}`,
      ["only the owner can transfer ownership; a transfer from anybody else is a claim about somebody else's property"],
    );
  }
  if (options.buyer.did !== options.newOwner) {
    throw new PassportError(`the buyer's acceptance must be signed by ${options.newOwner}, and it is signed by ${options.buyer.did}`);
  }
  if (options.newOwner === options.currentOwner) {
    throw new PassportError("a transfer to the current owner transfers nothing");
  }
  const claims: OwnershipTransferClaims = {
    did: options.did,
    from: options.currentOwner,
    to: options.newOwner,
    iat: options.now.toISOString(),
    price: options.price ?? null,
    asset_value: options.assetValue ?? null,
    previous_record_hash: options.previousRecordHash ?? null,
  };
  return {
    authorisation: await signClaims(claims, options.seller),
    acceptance: await signClaims(claims, options.buyer),
    record_hash: transferRecordHash(claims),
  };
}

export interface VerifyOwnershipTransferOptions {
  /** The passport's DID, so a transfer about another DID can be refused. */
  did: string;
  /** The owner the passport records before this transfer, or null when the caller does not know it. */
  currentOwner?: string | null;
  /** The record this one must follow, or null when it is the first. Omit to skip the chain check. */
  previousRecordHash?: string | null;
  /** The key for a DID, or null when the caller cannot resolve it. Never fetched here. */
  resolveKey: (did: string, keyId: string) => Record<string, unknown> | null;
}

export interface OwnershipTransferVerdict {
  valid: boolean;
  claims: OwnershipTransferClaims | null;
  problems: string[];
}

async function verifySigned(
  jws: string,
  label: "authorisation" | "acceptance",
  resolveKey: VerifyOwnershipTransferOptions["resolveKey"],
): Promise<{ claims: OwnershipTransferClaims | null; signer: string | null; problem: string | null }> {
  const parts = jws.split(".");
  if (parts.length !== 3) return { claims: null, signer: null, problem: `the ${label} is not a compact JWS` };
  let header: { kid?: unknown; typ?: unknown };
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { kid?: unknown; typ?: unknown };
  } catch {
    return { claims: null, signer: null, problem: `the ${label}'s header is not JSON` };
  }
  if (header.typ !== OWNERSHIP_TRANSFER_TYP) {
    return { claims: null, signer: null, problem: `the ${label} is a ${JSON.stringify(header.typ)} rather than an ownership transfer` };
  }
  if (typeof header.kid !== "string" || header.kid.length === 0) {
    return { claims: null, signer: null, problem: `the ${label} names no key` };
  }
  const did = header.kid.includes("#") ? (header.kid.split("#")[0] as string) : null;
  if (did === null) {
    return { claims: null, signer: null, problem: `the ${label}'s key id ${JSON.stringify(header.kid)} does not name a DID` };
  }
  const key = resolveKey(did, header.kid);
  if (key === null) {
    return { claims: null, signer: null, problem: `no key for ${header.kid}, so the ${label} cannot be checked` };
  }
  let payload: Uint8Array;
  try {
    ({ payload } = await compactVerify(jws, key as never, { algorithms: ["EdDSA"] }));
  } catch (error) {
    return { claims: null, signer: null, problem: `the ${label} does not verify: ${(error as Error).message}` };
  }
  return { claims: JSON.parse(new TextDecoder().decode(payload)) as OwnershipTransferClaims, signer: did, problem: null };
}

/**
 * Check one transfer: both signatures, both parties, the DID it names, and optionally the record it
 * follows.
 */
export async function verifyOwnershipTransfer(
  transfer: OwnershipTransfer,
  options: VerifyOwnershipTransferOptions,
): Promise<OwnershipTransferVerdict> {
  const problems: string[] = [];
  const seller = await verifySigned(transfer.authorisation, "authorisation", options.resolveKey);
  const buyer = await verifySigned(transfer.acceptance, "acceptance", options.resolveKey);
  if (seller.problem !== null) problems.push(seller.problem);
  if (buyer.problem !== null) problems.push(buyer.problem);
  if (seller.claims === null || buyer.claims === null) return { valid: false, claims: seller.claims, problems };

  const claims = seller.claims;
  if (canonicalize(buyer.claims) !== canonicalize(claims)) {
    problems.push("the two signatures are over different claims: the buyer accepted something else");
  }
  if (seller.signer !== null && seller.signer !== claims.from) {
    problems.push(`the authorisation is signed by ${seller.signer}, and the transfer leaves ${claims.from}`);
  }
  if (buyer.signer !== null && buyer.signer !== claims.to) {
    problems.push(`the acceptance is signed by ${buyer.signer}, and the transfer arrives at ${claims.to}`);
  }
  if (claims.did !== options.did) {
    problems.push(`the transfer is about ${claims.did}, and this passport is ${options.did}: a transfer moves ownership, not identity`);
  }
  if (options.currentOwner !== undefined && options.currentOwner !== null && claims.from !== options.currentOwner) {
    problems.push(`the transfer leaves ${claims.from}, and the passport records ${options.currentOwner} as its owner`);
  }
  if (claims.to === claims.from) {
    problems.push("the transfer names the same owner on both sides, so it transfers nothing");
  }
  if (Number.isNaN(Date.parse(claims.iat))) {
    problems.push(`the transfer's instant ${JSON.stringify(claims.iat)} is not a date`);
  }
  if (options.previousRecordHash !== undefined && claims.previous_record_hash !== options.previousRecordHash) {
    problems.push(
      `the transfer follows ${JSON.stringify(claims.previous_record_hash)}, and the record before it is ${JSON.stringify(options.previousRecordHash)}`,
    );
  }
  const expected = transferRecordHash(claims);
  if (expected !== transfer.record_hash) {
    problems.push(`the record hash is ${transfer.record_hash}, and its claims hash to ${expected}`);
  }
  return { valid: problems.length === 0, claims, problems };
}

/** One link of a passport's ownership history, as a reader holds it. */
export interface OwnershipRecord {
  transfer: OwnershipTransfer;
  claims: OwnershipTransferClaims;
}

/**
 * Who owned the passport at `instant`, given its history and the owner it started with. Returns null
 * when the history does not reach back that far, because "nobody owned it then" and "the history does
 * not say" are different answers and only one of them is true.
 */
export function ownerAt(
  history: readonly OwnershipRecord[],
  originalOwner: string,
  instant: Date,
): string | null {
  const records = [...history].sort((a, b) => Date.parse(a.claims.iat) - Date.parse(b.claims.iat));
  if (records.length === 0) return originalOwner;
  let owner: string | null = originalOwner;
  for (const record of records) {
    const at = Date.parse(record.claims.iat);
    if (Number.isNaN(at)) continue;
    if (at <= instant.getTime()) owner = record.claims.to;
    else break;
  }
  return owner;
}

/**
 * The value of an asset, from facts the passport already carries.
 *
 * The formula is published here because a value a registry computes has to be recomputable by the
 * party buying the asset, or the price is whatever the registry says it is:
 *
 *     value = (reputation / 100) * (1 + min(verified_tasks, 10_000) / 10_000) * tier_multiplier
 *
 * `reputation` is C4's MIZAN score in [0, 100], `verified_tasks` is C4's lifetime verified count, and
 * the tier multiplier is 1.00 for bronze, 1.25 silver, 1.50 gold, 2.00 platinum. Nothing here reads a
 * self-declared field: a passport without an economic record has no value to state, and this refuses
 * rather than returning zero, because zero is a price.
 */
export const ASSET_VALUE_TIER_MULTIPLIERS = {
  bronze: 1,
  silver: 1.25,
  gold: 1.5,
  platinum: 2,
} as const;

export interface AssetValueInputs {
  /** C4's MIZAN score, 0 to 100. */
  reputation: number;
  /** C4's lifetime verified task count. */
  verifiedTasks: number;
  /** C4's tier. */
  tier: keyof typeof ASSET_VALUE_TIER_MULTIPLIERS;
  /** What the value is denominated in. */
  currency: string;
  now: Date;
}

export function computeAssetValue(inputs: AssetValueInputs): AssetValue {
  if (!Number.isFinite(inputs.reputation) || inputs.reputation < 0 || inputs.reputation > 100) {
    throw new PassportError(`reputation must be between 0 and 100, got ${inputs.reputation}`);
  }
  if (!Number.isInteger(inputs.verifiedTasks) || inputs.verifiedTasks < 0) {
    throw new PassportError(`verifiedTasks must be a whole number of at least 0, got ${inputs.verifiedTasks}`);
  }
  const tierMultiplier = ASSET_VALUE_TIER_MULTIPLIERS[inputs.tier];
  if (tierMultiplier === undefined) {
    throw new PassportError(`tier must be one of ${Object.keys(ASSET_VALUE_TIER_MULTIPLIERS).join(", ")}, got ${JSON.stringify(inputs.tier)}`);
  }
  const tasks = Math.min(inputs.verifiedTasks, 10_000);
  const value = (inputs.reputation / 100) * (1 + tasks / 10_000) * tierMultiplier;
  return {
    amount: value.toFixed(6),
    currency: inputs.currency,
    computed_at: inputs.now.toISOString(),
    basis: `reputation ${inputs.reputation} / 100, verified_tasks ${tasks} capped at 10000, tier ${inputs.tier} x ${tierMultiplier}`,
  };
}
