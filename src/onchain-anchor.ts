// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A commitment to an action log, published so that tampering is detectable (R-088, SPEC §12.66).
 *
 * KRS-028 §4.2 asks that delegated actions be logged on chain via the passport. The whole log cannot go on a
 * chain: a chain charges for every byte it stores, forever, and an action log grows with every action an agent
 * takes, so "log everything on chain" is a requirement that prices an agent out of acting after a few thousand
 * delegations. What a chain is good for here is the one thing a log cannot do for itself: holding a value that
 * the log's owner cannot change afterwards.
 *
 * So the chain record is a commitment - the log's head hash, its length, the DID it belongs to and the instant -
 * and the log stays off-chain where it belongs. Anyone holding the chain record can take a log and check it:
 * the head must be the entry the anchor names, the length must be the anchor's, and every entry must chain to
 * the one before it. A log that was rewritten has a different head; a log that was shortened has a different
 * length; a log that was extended after the anchor is a log that is longer than the anchor, which is what a later
 * anchor is for.
 *
 * **What this does not do.** It does not put a third party between the parties: an operator that publishes an
 * anchor and then rewrites the log is caught by anyone who kept the anchor, but nothing here makes the operator
 * publish, or stops them publishing two anchors to two chains. Consensus and ordering by a body the parties do
 * not control are what a ledger adds, and this package cannot supply them. The row says so.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import type { ActionLogEntry } from "./delegation.js";
import { PassportError } from "./issue.js";

/** The anchor's `typ`, so a JWS for something else cannot be passed off as an anchor. */
export const ACTION_LOG_ANCHOR_TYP = "seshat-action-log-anchor+jws";

/** What an anchor states, and what a chain transaction would carry. */
export interface ActionLogAnchorClaims {
  /** The DID whose actions these are: the passport the log belongs to. */
  did: string;
  /** The head entry's hash: the value the log cannot change without the anchor disagreeing. */
  head: string;
  /** How many entries the log had when the anchor was made. */
  length: number;
  /** Where it was published, when an operator names the ledger: a chain id, a transaction, or a URL. */
  ledger: string | null;
  /** When, RFC 3339. */
  at: string;
}

/**
 * The bytes a chain transaction would carry: the anchor's commitment, 32 bytes in hex.
 *
 * A chain stores this and nothing else. It is the hash of the anchor's claims, so the record on chain names the
 * head, the length and the DID without holding any of the log's content.
 */
export function anchorCommitment(claims: ActionLogAnchorClaims): string {
  return sha3_256Hex(canonicalize(claims));
}

export interface IssueAnchorOptions {
  /** The log's entries, oldest first, as `LocalActionLog.all()` returns them. */
  entries: ActionLogEntry[];
  did: string;
  /** Who signs the anchor: the passport's key, so the anchor is the subject's own statement. */
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  ledger?: string | null;
}

/** Sign an anchor over a log's current head and length. */
export async function issueActionLogAnchor(options: IssueAnchorOptions): Promise<string> {
  if (options.signer.did !== options.did) {
    throw new PassportError(
      `an anchor is the subject's statement about its own log, and ${options.signer.did} is signing for ${options.did}`,
    );
  }
  const entries = options.entries;
  const head = entries.length === 0 ? "" : (entries[entries.length - 1] as ActionLogEntry).hash;
  if (head === "") {
    throw new PassportError(
      "an anchor over an empty log anchors nothing",
      ["an empty head cannot be told apart from a log whose entries were all removed"],
    );
  }
  const claims: ActionLogAnchorClaims = {
    did: options.did,
    head,
    length: entries.length,
    ledger: options.ledger ?? null,
    at: options.now.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: ACTION_LOG_ANCHOR_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface ActionLogAnchorVerdict {
  valid: boolean;
  claims: ActionLogAnchorClaims | null;
  /** The 32-byte value the chain record holds, when the anchor's signature verified. */
  commitment: string | null;
  errors: string[];
}

/**
 * Check a log against an anchor.
 *
 * Three things, and the verdict names which failed: the anchor is the subject's signature; the log's length is
 * the anchored length and its head is the anchored head; and the log's own chain holds. A log longer than the
 * anchor is refused as a log the anchor does not cover - a later anchor is the way to cover more, never a
 * truncated check that happens to pass.
 */
export async function verifyActionLogAnchor(options: {
  anchor: string;
  entries: ActionLogEntry[];
  did: string;
  resolveKey: (did: string, keyId: string) => Record<string, unknown> | null;
}): Promise<ActionLogAnchorVerdict> {
  const parts = options.anchor.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, commitment: null, errors: ["the anchor is not a compact JWS"] };
  let header: { typ?: unknown; kid?: unknown };
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown; kid?: unknown };
  } catch {
    return { valid: false, claims: null, commitment: null, errors: ["the anchor's header is not JSON"] };
  }
  if (header.typ !== ACTION_LOG_ANCHOR_TYP) {
    return { valid: false, claims: null, commitment: null, errors: [`the header says ${JSON.stringify(header.typ)}, not ${ACTION_LOG_ANCHOR_TYP}`] };
  }
  const claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as ActionLogAnchorClaims;
  const key = typeof header.kid === "string" ? options.resolveKey(claims.did, header.kid) : null;
  if (key === null) return { valid: false, claims, commitment: null, errors: [`no key is held for ${claims.did}`] };
  try {
    await compactVerify(options.anchor, key as never, { algorithms: ["EdDSA"] });
  } catch {
    return { valid: false, claims, commitment: null, errors: [`the anchor does not verify against ${claims.did}'s key`] };
  }
  if (claims.did !== options.did) {
    return { valid: false, claims, commitment: null, errors: [`the anchor is about ${claims.did}, and this log is ${options.did}`] };
  }
  const commitment = anchorCommitment(claims);

  const errors: string[] = [];
  if (options.entries.length !== claims.length) {
    errors.push(
      `the log has ${options.entries.length} entries and the anchor covers ${claims.length}: ${options.entries.length > claims.length ? "an entry was added after the anchor" : "entries were removed after the anchor"}`,
    );
  }
  const head = options.entries.length === 0 ? "" : (options.entries[options.entries.length - 1] as ActionLogEntry).hash;
  if (head !== claims.head) {
    errors.push(`the log's head is ${head || "(empty)"}, and the anchor names ${claims.head}`);
  }
  // The log's own chain, so a rewritten entry inside the anchored length is caught as well as a rewritten head.
  let prev = "";
  for (let index = 0; index < options.entries.length; index += 1) {
    const entry = options.entries[index] as ActionLogEntry;
    if (entry.prev !== prev) {
      errors.push(`entry ${index} points at ${JSON.stringify(entry.prev)}, and the entry before it hashes to ${JSON.stringify(prev)}`);
      break;
    }
    const body = { action: entry.action, actor: entry.actor, grant_hash: entry.grant_hash, at: entry.at, prev };
    if (sha3_256Hex(canonicalize(body)) !== entry.hash) {
      errors.push(`entry ${index} does not hash to the value it carries: it was rewritten`);
      break;
    }
    prev = entry.hash;
  }
  return { valid: errors.length === 0, claims, commitment, errors };
}
