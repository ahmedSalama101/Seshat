// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * An account's wallet, and the rule that an agent cannot spend from it (SPEC §12.8).
 *
 * This is platform state, not protocol state. Nothing here is signed, nothing here is a credential,
 * and a verifier that never sees an account record can still check every payment: a receipt names a
 * payer by DID, and the DID-to-address binding is the verifier's own configuration either way.
 *
 * What it records is the shape a human's money has when several agents work for them:
 *
 *   - **One address per account.** Every agent under the account is paid at that address, so money
 *     sent to any of them lands in the human's wallet by construction rather than by a promise.
 *   - **The platform holds the address, never the key.** A platform that held the key would be a
 *     custodian, and a custodian claiming "the agent cannot spend" would be lying: whoever holds the
 *     key is the spender.
 *   - **Spending is a separate, funded sub-wallet with its own cap**, and its own keypair. Not an
 *     address derived from the account key: a derived address hands the agent enough to reconstruct
 *     the master, which defeats the whole point. An agent that needs money asks the human for a
 *     top-up.
 *
 * So the two rules this module exists to hold: an account cannot exist without an address, and an
 * agent can never spend from the account wallet - not because it is told not to, but because the
 * record gives it no way to.
 */

import { isDidSeshat } from "./didseshat.js";
import { PassportError } from "./issue.js";
import { CURRENCY } from "./currency.js";

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const DECIMAL = /^\d+(?:\.\d{1,6})?$/;
const RAIL = /^[a-z][a-z0-9._:-]{0,63}$/;

/** A wallet an agent may spend from: its own keypair, funded by the human, with its own cap. */
export interface SubWallet {
  /** The agent that holds this key. */
  did: string;
  /** The agent's own address. It is never the account address. */
  address: string;
  /** The most this agent may spend from it, in the account's unit. */
  cap: string;
}

/** One human's wallet, and the agents paid at it. */
export interface AccountRecord {
  /** The human's DID: the account's owner, and the party every payment under it is really from or to. */
  owner_did: string;
  /** The one address the account's agents are paid at. The platform stores this, never a key. */
  address: string;
  /** The rail the address settles on, so an address is never read as belonging to another chain. */
  rail: string;
  /** The unit the account's jobs are priced in. */
  currency: string;
  /** Every agent under the account. Each is paid at `address`. */
  agents: string[];
  /** The funded sub-wallets an agent may spend from. An agent with none can receive but not spend. */
  subwallets: SubWallet[];
}

/** Structural problems with an account record. Empty means it is well formed. */
export function validateAccount(record: unknown): string[] {
  const issues: string[] = [];
  if (record === null || typeof record !== "object" || Array.isArray(record)) {
    return ["an account record must be an object"];
  }
  const r = record as Record<string, unknown>;
  if (!isDidSeshat(r.owner_did)) issues.push("owner_did must be the human's did:seshat identifier");
  // An account without an address is not an account: every agent under it would have nowhere to be
  // paid, and the promise that money reaches the owner's wallet would be a promise about nothing.
  if (typeof r.address !== "string" || !ADDRESS.test(r.address)) {
    issues.push("address is required: an account exists only with the one address its agents are paid at");
  }
  if (typeof r.rail !== "string" || !RAIL.test(r.rail)) issues.push('rail must be a token such as "x402:eip155:8453:usdc"');
  if (typeof r.currency !== "string" || !CURRENCY.test(r.currency)) issues.push('currency must be a unit name such as "USDC"');
  if (!Array.isArray(r.agents)) {
    issues.push("agents must be an array of DIDs, empty when nobody has been added yet");
  } else {
    const seen = new Set<string>();
    for (const did of r.agents) {
      if (!isDidSeshat(did)) issues.push(`${JSON.stringify(did)} is not a did:seshat identifier`);
      else if (seen.has(did)) issues.push(`${did} is listed twice`);
      else seen.add(did);
    }
  }
  if (r.subwallets === undefined) {
    issues.push("subwallets must be an array, empty when no agent has one: spending is never a default");
  } else if (!Array.isArray(r.subwallets)) {
    issues.push("subwallets must be an array");
  } else {
    const account = typeof r.address === "string" ? r.address.toLowerCase() : "";
    const seen = new Set<string>();
    for (const entry of r.subwallets as SubWallet[]) {
      if (entry === null || typeof entry !== "object") {
        issues.push("a sub-wallet must be an object");
        continue;
      }
      if (!isDidSeshat(entry.did)) issues.push(`${JSON.stringify(entry.did)} is not a did:seshat identifier`);
      else if (seen.has(entry.did)) issues.push(`${entry.did} has more than one sub-wallet`);
      else seen.add(entry.did);
      if (typeof entry.address !== "string" || !ADDRESS.test(entry.address)) {
        issues.push(`the sub-wallet for ${String(entry.did)} needs its own address`);
      } else if (entry.address.toLowerCase() === account) {
        // The rule, in the place a mistake would be made: a sub-wallet that is the account address is
        // an agent holding the account's money, which is the one thing this record exists to prevent.
        issues.push(`the sub-wallet for ${String(entry.did)} is the account address: an agent that spends from the account wallet is the owner, not an agent`);
      }
      if (typeof entry.cap !== "string" || !DECIMAL.test(entry.cap) || Number(entry.cap) <= 0) {
        issues.push(`the sub-wallet for ${String(entry.did)} needs a positive cap such as "25.00"`);
      }
    }
  }
  for (const key of Object.keys(r)) {
    if (!["owner_did", "address", "rail", "currency", "agents", "subwallets"].includes(key)) {
      issues.push(`account.${key} is not a member of an account record`);
    }
  }
  return issues;
}

/** Refuse an account record that breaks the rules. */
export function assertAccount(record: unknown): AccountRecord {
  const issues = validateAccount(record);
  if (issues.length > 0) throw new PassportError("the account record is malformed", issues);
  return record as AccountRecord;
}

/**
 * Where an agent under this account is paid.
 *
 * Always the account's address: money sent to any agent lands in the human's wallet, because there is
 * only one address and the agent does not need to be trusted for it to be true.
 */
export function receivingAddressFor(account: AccountRecord, did: string): string | null {
  return account.agents.includes(did) ? account.address : null;
}

/**
 * Where an agent under this account may spend from.
 *
 * Its own funded sub-wallet, or nothing. The account address is never returned, whatever the record
 * says, so an agent cannot spend from the account wallet even if a record were written to allow it:
 * this function is the rule, and validation refuses such a record before it exists.
 */
export function spendingAddressFor(account: AccountRecord, did: string): string | null {
  if (!account.agents.includes(did)) return null;
  const sub = account.subwallets.find((entry) => entry.did === did);
  if (!sub) return null;
  return sub.address.toLowerCase() === account.address.toLowerCase() ? null : sub.address;
}

/** The cap on an agent's own spending, or null when it has no sub-wallet to spend from. */
export function spendingCapFor(account: AccountRecord, did: string): string | null {
  if (spendingAddressFor(account, did) === null) return null;
  return account.subwallets.find((entry) => entry.did === did)?.cap ?? null;
}

/**
 * The rail configuration entries an account implies, for a verifier that accepts this account.
 *
 * Receiving is safe without a key and spending needs the human's signature, so the binding a verifier
 * holds is the same either way: each agent DID to the account address for receiving, and to its own
 * sub-wallet where it has one. Both are this verifier's claim, not the chain's.
 */
export function accountBindings(account: AccountRecord): Record<string, string[]> {
  const bindings: Record<string, string[]> = {};
  for (const did of account.agents) {
    const addresses = [account.address];
    const spending = spendingAddressFor(account, did);
    if (spending !== null) addresses.push(spending);
    bindings[did] = addresses;
  }
  return bindings;
}
