// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Anchoring: one interface, and whatever is underneath it (R-029, R-088).
 *
 * Two requirements were stuck on the same sentence - a DID registered on chain before C1 is issued, and a
 * delegated action logged on chain - and both were stuck for the same reason: the papers assume a chain
 * this build does not have. That is a reason to separate the property from the ledger, not a reason to
 * leave the requirement open. The property is small: **a value, bound to an identifier, that the party
 * who wrote it cannot change afterwards.**
 *
 * So this module defines one interface and two implementations of it:
 *
 * - `LocalAnchor` is an append-only hash chain in memory. It runs in CI, in a test, on a machine with no
 *   network, and it is enough to prove the logic that uses it.
 * - `JsonRpcAnchor` writes to a real chain over JSON-RPC. `demo/rail-settlement.mjs` already reads Base
 *   Sepolia (`https://sepolia.base.org`, chain 84532), and this adapter takes the same endpoint: the write
 *   is a transaction whose calldata is the record, and the read is that transaction read back.
 *
 * **What the interface does not pretend.** A chain cannot be searched by our identifier, so an adapter
 * keeps an index from identifier to transaction. That index is the operator's, not the chain's: losing it
 * loses the pointer, not the value. The chain supplies ordering and immutability; it does not supply a
 * lookup, and it does not know what a DID is.
 *
 * A third implementation - for a chain this build does not have - is a new class behind the same
 * interface, and nothing above it changes.
 */

import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";
import { httpJsonRpc, type JsonRpcCall } from "./rail.js";

/** What an anchor is asked to hold: a hash, the identifier it belongs to, and when it was written. */
export interface AnchorRecord {
  /** The identifier the hash is bound to: a DID, an action log's DID, anything with a name. */
  id: string;
  /** The value that must not change: a hex digest. */
  hash: string;
  /** When the record was made, RFC 3339. */
  at: string;
}

/** What an anchor returns once the value is held: where it can be read back from. */
export interface AnchorReceipt {
  id: string;
  hash: string;
  /** The anchor's own reference for the write: a chain transaction, an entry digest, a file offset. */
  reference: string;
  at: string;
}

/** What an anchor reads back. `found: false` is a miss, not an error. */
export interface AnchorReading {
  id: string;
  found: boolean;
  hash: string | null;
  reference: string | null;
  at: string | null;
  /**
   * What the chain said about the transaction, when the anchor can ask.
   *
   * These are optional because an anchor that is not a chain cannot make the claim: `LocalAnchor` leaves
   * them absent, and an absent field means "this anchor does not say", which is not the same as "fine".
   */
  status?: string | null;
  confirmations?: number | null;
  /** The identifier the calldata itself names, so a reader can compare it with the one it asked for. */
  recordId?: string | null;
  from?: string | null;
  to?: string | null;
  chainId?: string | null;
}

/**
 * What is underneath an anchor, in the terms a verdict has to use.
 *
 * A chain and a transparency log give the same property by different means and at different cost, and a
 * verdict that reported one as the other would be reporting an attestation nobody made. So every check
 * carries which one it is, and the words are fixed here rather than left to a caller's phrasing.
 */
export type AnchorAttestation = "chain" | "log" | "local";

/** Whether what was read is what was written. */
export interface AnchorCheck {
  id: string;
  matches: boolean;
  found: boolean;
  expected: string;
  read: string | null;
  reference: string | null;
  /** Which attestation answered. A check without it is a check that does not say what it is. */
  attestedBy?: AnchorAttestation;
  reason: string;
}

/** The interface. Three methods, and the third is the one that matters. */
export interface Anchor {
  /** What is underneath: `local`, `json-rpc`, or the name of whatever comes next. */
  readonly kind: string;
  /** Which of the three attestations this is, so a verdict can say it without guessing from `kind`. */
  readonly attestedBy?: AnchorAttestation;
  write(record: AnchorRecord): Promise<AnchorReceipt>;
  read(id: string): Promise<AnchorReading>;
  verify(id: string, expectedHash: string): Promise<AnchorCheck>;
}

const HASH = /^[0-9a-f]{64}$/;

function checkRecord(record: AnchorRecord): void {
  if (typeof record.id !== "string" || record.id.length === 0) {
    throw new PassportError("an anchor record names the identifier its hash belongs to");
  }
  if (typeof record.hash !== "string" || !HASH.test(record.hash)) {
    throw new PassportError(`an anchor holds a sha3-256 digest, got ${JSON.stringify(record.hash)}`);
  }
  if (typeof record.at !== "string" || Number.isNaN(Date.parse(record.at))) {
    throw new PassportError(`an anchor record carries an RFC 3339 instant, got ${JSON.stringify(record.at)}`);
  }
}

/** The digest of one local entry: the record plus the entry before it, so the chain cannot be edited. */
function entryDigest(previous: string, record: AnchorRecord): string {
  return sha3_256Hex(canonicalize({ previous, id: record.id, hash: record.hash, at: record.at }));
}

/**
 * An append-only hash chain, in memory.
 *
 * Each entry commits to the one before it, so removing or editing an entry breaks every digest after it.
 * `root()` is the head of the chain: a single value that stands for everything written.
 */
export class LocalAnchor implements Anchor {
  readonly kind = "local";
  readonly attestedBy: AnchorAttestation = "local";
  private readonly entries: { record: AnchorRecord; digest: string; previous: string }[] = [];

  async write(record: AnchorRecord): Promise<AnchorReceipt> {
    checkRecord(record);
    const previous = this.entries.length === 0 ? "0".repeat(64) : (this.entries[this.entries.length - 1] as { digest: string }).digest;
    const digest = entryDigest(previous, record);
    this.entries.push({ record: { ...record }, digest, previous });
    return { id: record.id, hash: record.hash, reference: digest, at: record.at };
  }

  async read(id: string): Promise<AnchorReading> {
    for (let i = this.entries.length - 1; i >= 0; i -= 1) {
      const entry = this.entries[i];
      if (entry !== undefined && entry.record.id === id) {
        return { id, found: true, hash: entry.record.hash, reference: entry.digest, at: entry.record.at };
      }
    }
    return { id, found: false, hash: null, reference: null, at: null };
  }

  async verify(id: string, expectedHash: string): Promise<AnchorCheck> {
    const reading = await this.read(id);
    if (!reading.found) {
      return { id, matches: false, found: false, expected: expectedHash, read: null, reference: null, attestedBy: "local", reason: "nothing is anchored under this identifier" };
    }
    const matches = reading.hash === expectedHash;
    return {
      id,
      matches,
      found: true,
      expected: expectedHash,
      read: reading.hash,
      reference: reading.reference,
      attestedBy: "local",
      reason: matches
        ? "the anchored value is the value that was written"
        : `the anchored value is ${String(reading.hash)}, and this one is ${expectedHash}`,
    };
  }

  /** The head of the chain: one value standing for every entry, in order. */
  root(): string {
    return this.entries.length === 0 ? "0".repeat(64) : (this.entries[this.entries.length - 1] as { digest: string }).digest;
  }

  /** Every entry, oldest first. What a test needs to show the chain is append-only. */
  all(): readonly { record: AnchorRecord; digest: string; previous: string }[] {
    return this.entries.map((entry) => ({ record: { ...entry.record }, digest: entry.digest, previous: entry.previous }));
  }
}

/** What the JSON-RPC adapter needs: a way to read the chain, and a way to send a transaction to it. */
export interface JsonRpcAnchorOptions {
  /** The endpoint. Base Sepolia is `https://sepolia.base.org`, chain 84532. */
  rpc: JsonRpcCall;
  /** Sends one transaction carrying `data` and returns its hash. The signer is the caller's. */
  send: (data: string) => Promise<string>;
  /**
   * Identifier to transaction hash, kept by the operator because a chain cannot be searched by our
   * identifier. Losing it loses the pointer, not the value.
   */
  index: Map<string, string>;
  /** What to call this chain in a verdict, such as `base-sepolia`. */
  chain?: string;
  /**
   * Blocks that must be on top of the one that holds a record before it counts as held. One by default:
   * a transaction in the block being built can still be dropped by a reorg, and a verdict that says "the
   * chain holds this" about one of those is a verdict about the mempool.
   */
  minConfirmations?: number;
  /**
   * What this operator's own transactions look like, when it wants them checked: the address it sends
   * from, the address it writes to, and the chain id. Declaring them turns a transaction that carries the
   * right calldata from somebody else into a refusal.
   */
  expect?: { from?: string; to?: string; chainId?: number };
}

/** The record, as calldata: `0x` and the canonical JSON in hex. Small on purpose. */
export function encodeAnchorData(record: AnchorRecord): string {
  return "0x" + Buffer.from(canonicalize(record), "utf8").toString("hex");
}

/** The record back out of a transaction's input. Throws when the bytes are not a record. */
export function decodeAnchorData(data: string): AnchorRecord {
  const hex = data.startsWith("0x") ? data.slice(2) : data;
  if (hex.length === 0) throw new PassportError("a transaction with no calldata carries no anchor");
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(hex, "hex").toString("utf8"));
  } catch {
    throw new PassportError("a transaction's calldata is not an anchor record");
  }
  const record = parsed as AnchorRecord;
  checkRecord(record);
  return { id: record.id, hash: record.hash, at: record.at };
}

/**
 * A real chain behind the same interface.
 *
 * The write is a transaction whose calldata is the record; the read is that transaction fetched by hash
 * and decoded. Nothing here invents a contract: a chain that stores bytes and returns them is enough for
 * "a value the writer cannot change afterwards", and a contract would add an ABI to maintain without
 * adding that property.
 */
export class JsonRpcAnchor implements Anchor {
  readonly kind: string;
  readonly attestedBy: AnchorAttestation = "chain";
  private readonly options: JsonRpcAnchorOptions;

  constructor(options: JsonRpcAnchorOptions) {
    this.options = options;
    this.kind = options.chain ?? "json-rpc";
  }

  async write(record: AnchorRecord): Promise<AnchorReceipt> {
    checkRecord(record);
    const data = encodeAnchorData(record);
    const transaction = await this.options.send(data);
    if (typeof transaction !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(transaction)) {
      throw new PassportError(`a chain answers with a transaction hash, got ${JSON.stringify(transaction)}`);
    }
    this.options.index.set(record.id, transaction);
    return { id: record.id, hash: record.hash, reference: transaction, at: record.at };
  }

  async read(id: string): Promise<AnchorReading> {
    const transaction = this.options.index.get(id);
    if (transaction === undefined) return { id, found: false, hash: null, reference: null, at: null };
    const body = (await this.options.rpc("eth_getTransactionByHash", [transaction])) as {
      input?: unknown;
      from?: unknown;
      to?: unknown;
      chainId?: unknown;
    } | null;
    if (body === null || typeof body !== "object" || typeof body.input !== "string") {
      return { id, found: false, hash: null, reference: transaction, at: null };
    }
    const record = decodeAnchorData(body.input);
    // A transaction that exists is not a transaction that landed. The receipt is where the chain says
    // whether it succeeded and which block holds it, and a receipt that is not there yet means the
    // transaction is still waiting, which is not an anchor.
    const receipt = (await this.options.rpc("eth_getTransactionReceipt", [transaction])) as {
      status?: unknown;
      blockNumber?: unknown;
    } | null;
    let confirmations: number | null = null;
    if (receipt !== null && typeof receipt === "object" && typeof receipt.blockNumber === "string") {
      const latest = await this.options.rpc("eth_blockNumber", []);
      if (typeof latest === "string") {
        confirmations = Number(BigInt(latest) - BigInt(receipt.blockNumber) + 1n);
      }
    }
    return {
      id,
      found: true,
      hash: record.hash,
      reference: transaction,
      at: record.at,
      status: receipt !== null && typeof receipt === "object" && typeof receipt.status === "string" ? receipt.status : null,
      confirmations,
      recordId: record.id,
      from: typeof body.from === "string" ? body.from : null,
      to: typeof body.to === "string" ? body.to : null,
      chainId: typeof body.chainId === "string" ? body.chainId : null,
    };
  }

  async verify(id: string, expectedHash: string): Promise<AnchorCheck> {
    const reading = await this.read(id);
    if (!reading.found) {
      return { id, matches: false, found: false, expected: expectedHash, read: null, reference: reading.reference, attestedBy: "chain", reason: "nothing is anchored under this identifier, or the chain did not answer for it" };
    }
    const refusals = chainRefusals(id, reading, this.options);
    const matches = reading.hash === expectedHash && refusals.length === 0;
    const holds = `the chain holds ${String(reading.hash)} for ${id}`;
    let reason: string;
    if (refusals.length > 0) {
      reason = `${holds}, but ${refusals.join("; ")}`;
    } else if (matches) {
      reason = `the chain holds ${expectedHash} for ${id}`;
    } else {
      reason = `${holds}, and this one is ${expectedHash}`;
    }
    return {
      id,
      matches,
      found: true,
      expected: expectedHash,
      read: reading.hash,
      reference: reading.reference,
      attestedBy: "chain",
      reason,
    };
  }
}

/**
 * What the chain has to have said before its word counts as holding a value.
 *
 * Each entry is a separate way a transaction can carry the right bytes and still not be an anchor: it is
 * still waiting, it ran and reverted, it is not buried under enough blocks, it carries somebody else's
 * record, or it was sent by somebody else from somewhere else. Naming them one by one keeps the verdict
 * honest about which one happened instead of collapsing them into "no".
 */
function chainRefusals(id: string, reading: AnchorReading, options: { minConfirmations?: number; expect?: { from?: string; to?: string; chainId?: number } }): string[] {
  const refusals: string[] = [];
  if (reading.recordId !== undefined && reading.recordId !== null && reading.recordId !== id) {
    refusals.push(`the record in its calldata is for ${String(reading.recordId)}, and this is ${id}`);
  }
  if (reading.status === undefined || reading.status === null) {
    refusals.push("the chain has the transaction but no receipt for it, so it is still waiting and a waiting transaction holds nothing");
  } else if (reading.status !== "0x1") {
    refusals.push(`the transaction that carries it did not succeed (status ${String(reading.status)}), so nothing was written`);
  }
  const required = options.minConfirmations ?? 1;
  if (reading.confirmations === undefined || reading.confirmations === null) {
    refusals.push("the anchor cannot say how many blocks are on top of it");
  } else if (reading.confirmations < required) {
    refusals.push(`it has ${String(reading.confirmations)} confirmation(s) and ${String(required)} are required`);
  }
  const expect = options.expect ?? {};
  if (expect.from !== undefined && typeof reading.from === "string" && expect.from.toLowerCase() !== reading.from.toLowerCase()) {
    refusals.push(`it was sent by ${String(reading.from)}, and this operator writes from ${expect.from}`);
  }
  if (expect.to !== undefined && typeof reading.to === "string" && expect.to.toLowerCase() !== reading.to.toLowerCase()) {
    refusals.push(`it was sent to ${String(reading.to)}, and this operator writes to ${expect.to}`);
  }
  if (expect.chainId !== undefined && typeof reading.chainId === "string" && BigInt(reading.chainId) !== BigInt(expect.chainId)) {
    refusals.push(`it is on chain ${String(reading.chainId)}, and this operator is on chain ${String(expect.chainId)}`);
  }
  return refusals;
}

/** The default reader for a real endpoint, so a caller needs one line and no imports from `rail`. */
export function rpcFor(url: string): JsonRpcCall {
  return httpJsonRpc(url);
}

// ---------------------------------------------------------------------------
// The two requirements this interface exists for
// ---------------------------------------------------------------------------

/** The identifier a DID's registration is anchored under. */
export function didRegistrationId(did: string): string {
  return `did-registration:${did}`;
}

/** The identifier an action log's head is anchored under. */
export function actionLogAnchorId(did: string): string {
  return `action-log:${did}`;
}

/**
 * R-029: register the DID before C1 is issued.
 *
 * What goes on the anchor is the digest of the DID's document, not the document: a chain that stored
 * documents would be a chain that stores the keys it is supposed to help you trust, and the digest is
 * enough to answer the question the requirement asks - was this DID written down before its first
 * credential, and is the document still the one that was written down.
 */
export async function anchorDidRegistration(
  anchor: Anchor,
  options: { did: string; documentHash: string; at: string },
): Promise<AnchorReceipt> {
  if (typeof options.did !== "string" || options.did.length === 0) {
    throw new PassportError("registering a DID names the DID");
  }
  return anchor.write({ id: didRegistrationId(options.did), hash: options.documentHash, at: options.at });
}

/** Whether the anchor still holds this document digest for this DID. */
export async function verifyDidRegistration(anchor: Anchor, did: string, documentHash: string): Promise<AnchorCheck> {
  return anchor.verify(didRegistrationId(did), documentHash);
}

/**
 * R-088: the action log's head, anchored so a rewritten log disagrees with it.
 *
 * The head and the length are hashed together, because either one alone is not enough: a head alone
 * lets a log be shortened to a prefix that still ends at that head only if the length agrees, and a
 * length alone says nothing about the entries.
 */
export function actionLogCommitment(head: string, length: number): string {
  if (typeof head !== "string" || head.length === 0) throw new PassportError("an action log commitment names the head");
  if (!Number.isInteger(length) || length < 0) throw new PassportError(`an action log has a whole length, got ${JSON.stringify(length)}`);
  return sha3_256Hex(canonicalize({ head, length }));
}

/** Anchor the head and length of an action log. */
export async function anchorActionLogHead(
  anchor: Anchor,
  options: { did: string; head: string; length: number; at: string },
): Promise<AnchorReceipt> {
  return anchor.write({ id: actionLogAnchorId(options.did), hash: actionLogCommitment(options.head, options.length), at: options.at });
}

/** Whether the anchor holds this head and length for this DID's action log. */
export async function verifyActionLogHead(
  anchor: Anchor,
  options: { did: string; head: string; length: number },
): Promise<AnchorCheck> {
  return anchor.verify(actionLogAnchorId(options.did), actionLogCommitment(options.head, options.length));
}

/** Which attestation an anchor gives, or `unknown` when it does not say. Never guessed from `kind`. */
export function attestedByOf(anchor: Anchor): AnchorAttestation | "unknown" {
  return anchor.attestedBy ?? "unknown";
}
