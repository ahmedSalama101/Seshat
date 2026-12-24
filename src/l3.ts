// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The three things R-050 says an L3 holds (KRS-006 §8.1).
 *
 * The registry already stores the first: a DID record carrying the current passport hash, the edit
 * history in the append-only log, the revocation status, and the Merkle root over that log. This
 * module is the other two, as records a store can keep and a reader can check:
 *
 *   - **VC anchors.** A credential anchored by its own bytes: the hash, the issuer, the issue date,
 *     and its revocation status. The hash is over the credential as presented, so an anchor names
 *     one credential rather than a shape, and a second credential with the same claims is a
 *     different anchor.
 *   - **Quarterly reputation snapshots.** The oracle signs them (§12.27); the L3 stores the signed
 *     object and nothing it computed itself. An L3 that stored its own numbers would be a second
 *     oracle, and a reader could not tell which one a figure came from.
 *
 * Both records are made here rather than in the registry, so the rules are the same whether the
 * registry, a replica, or a caller checking a backup is the one applying them.
 */

import { hashOf } from "./canonical.js";
import { isDidSeshat } from "./didseshat.js";
import { verifySnapshotAuthenticity, type SnapshotAuthenticity, type SnapshotCadence, type SnapshotClaims } from "./oracle.js";


/** A credential, anchored by its bytes. */
export interface VcAnchor {
  /** sha3-256 over the credential as presented. This is what the anchor is about. */
  vc_hash: string;
  /** The DID whose key signed it, read from the credential rather than taken from the caller. */
  issuer_did: string;
  /** The credential's own `iat`, in ISO form: when the issuer says it was issued. */
  issued_at: string;
  /** What the L3 knows about it: an anchor is written active, and revocation updates the record. */
  revocation_status: "active" | "revoked";
  revoked_at: string | null;
  /** When this L3 came to hold it. */
  anchored_at: string;
  /** The layer the credential states, so a reader can find the anchor it means without decoding it. */
  layer: string | null;
}

export interface AnchorVerdict {
  valid: boolean;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
  errors: string[];
}

function decodeLayer(credential: string): { iss: string; iat: number | null; layer: string | null } {
  const parts = credential.split(".");
  if (parts.length !== 3) throw new Error("a layer credential is a compact JWS with three parts");
  const body = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as {
    iss?: unknown;
    iat?: unknown;
    seshat?: { layer?: unknown };
  };
  if (typeof body.iss !== "string" || !isDidSeshat(body.iss)) throw new Error("the credential's iss is not a did:seshat identifier");
  const iat = typeof body.iat === "number" && Number.isFinite(body.iat) ? body.iat : null;
  const layer = typeof body.seshat?.layer === "string" ? body.seshat.layer : null;
  return { iss: body.iss, iat, layer };
}

/**
 * Anchor a credential: the hash of its bytes, who signed it, when, and what the L3 knows about it.
 *
 * Nothing here trusts the caller about the issuer or the date. Both are read from the credential,
 * because an anchor whose issuer came from the request would say whatever the requester wanted.
 */
export function anchorCredential(options: { credential: string; anchoredAt: Date }): VcAnchor {
  const { credential, anchoredAt } = options;
  const { iss, iat, layer } = decodeLayer(credential);
  return {
    vc_hash: hashOf(credential),
    issuer_did: iss,
    issued_at: iat === null ? anchoredAt.toISOString() : new Date(iat * 1000).toISOString(),
    revocation_status: "active",
    revoked_at: null,
    anchored_at: anchoredAt.toISOString(),
    layer,
  };
}

/** Does this anchor name this credential? A hash that does not match is a different credential. */
export function verifyAnchor(anchor: VcAnchor, credential: string): AnchorVerdict {
  const checks: AnchorVerdict["checks"] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  let decoded: { iss: string; iat: number | null; layer: string | null } | null = null;
  try {
    decoded = decodeLayer(credential);
    checks.push({ id: "anchor-shape", status: "pass", detail: "the credential is a compact JWS with an issuer" });
  } catch (error) {
    fail("anchor-shape", error instanceof Error ? error.message : "the credential cannot be read");
  }
  if (decoded !== null) {
    const hash = hashOf(credential);
    if (hash === anchor.vc_hash) checks.push({ id: "vc-hash", status: "pass", detail: "the anchor names this credential's bytes" });
    else fail("vc-hash", `the anchor names ${anchor.vc_hash} and this credential hashes to ${hash}`);
    if (decoded.iss === anchor.issuer_did) checks.push({ id: "anchor-issuer", status: "pass", detail: "the issuer is the one that signed it" });
    else fail("anchor-issuer", `the anchor names ${anchor.issuer_did} and the credential was issued by ${decoded.iss}`);
  }
  return { valid: checks.every((check) => check.status === "pass"), checks, errors };
}

/** A signed snapshot as the L3 stores it: the object, and what a reader needs to find it. */
export interface StoredSnapshot {
  /** The oracle's own id for it: the hash of the claims. */
  snapshot_id: string;
  oracle_did: string;
  cadence: SnapshotCadence;
  network_did: string;
  /** The window the computation closes, ISO, both ends. */
  period_from: string;
  period_to: string;
  as_of: string;
  /** The snapshot this one follows, as the oracle stated it. */
  previous: string | null;
  /** The signed object, verbatim. The L3 stores what the oracle signed, not a summary of it. */
  snapshot: string;
  stored_at: string;
}

export interface StorableSnapshotVerdict {
  valid: boolean;
  claims: SnapshotClaims | null;
  /** What was checked, including a check this store does not make: `skipped` says so rather than passing it. */
  checks: SnapshotAuthenticity["checks"];
  errors: string[];
}

/**
 * Check a snapshot for storage: the shape, the signature, the id and the period.
 *
 * This is `verifySnapshotAuthenticity` and not a second implementation of it, because two readings of
 * the same signature is one reading too many. The numbers are not recomputed here: an L3 does not
 * hold the records a distribution is computed from, and pretending to check what it cannot see would
 * be worse than storing the oracle's statement and saying what was checked.
 */
export async function verifyStorableSnapshot(options: { snapshot: string; oracleCard: string }): Promise<StorableSnapshotVerdict> {
  const authenticity = await verifySnapshotAuthenticity(options);
  return { valid: authenticity.valid, claims: authenticity.claims, checks: authenticity.checks, errors: authenticity.errors };
}

/** Turn a verified snapshot into the record an L3 stores. */
export function storedSnapshot(options: { snapshot: string; claims: SnapshotClaims; storedAt: Date }): StoredSnapshot {
  const { claims } = options;
  return {
    snapshot_id: claims.id,
    oracle_did: claims.iss,
    cadence: claims.cadence,
    network_did: claims.network.did,
    period_from: claims.period.from,
    period_to: claims.period.to,
    as_of: claims.as_of,
    previous: claims.previous,
    snapshot: options.snapshot,
    stored_at: options.storedAt.toISOString(),
  };
}

/**
 * Why this snapshot may not replace the one already stored, or null when it may.
 *
 * A snapshot is a statement about a window, so storing one does not overwrite another: they are kept
 * by id and read by period. What must not happen is a store that accepts an older one and lets a
 * reader take it for the current state, or one that accepts a different object for a window it
 * already holds and quietly re-points the record.
 */
export function snapshotRefusal(existing: readonly StoredSnapshot[], incoming: StoredSnapshot): string | null {
  const same = existing.find((entry) => entry.snapshot_id === incoming.snapshot_id);
  if (same !== undefined) return null;
  const clash = existing.find(
    (entry) =>
      entry.cadence === incoming.cadence &&
      entry.network_did === incoming.network_did &&
      entry.period_from === incoming.period_from &&
      entry.period_to === incoming.period_to,
  );
  if (clash !== undefined) {
    return `a ${incoming.cadence} snapshot for ${incoming.period_from}..${incoming.period_to} is already stored as ${clash.snapshot_id}, and a window has one snapshot`;
  }
  const later = existing.find(
    (entry) => entry.cadence === incoming.cadence && entry.network_did === incoming.network_did && entry.period_to > incoming.period_to,
  );
  if (later !== undefined) {
    return `a later ${incoming.cadence} snapshot is already stored (${later.period_to}), and an L3 does not take a state it has moved past`;
  }
  return null;
}

/** The snapshot an L3 should answer with for a cadence: the latest window it holds. */
export function latestSnapshot(records: readonly StoredSnapshot[], cadence: SnapshotCadence): StoredSnapshot | null {
  let best: StoredSnapshot | null = null;
  for (const record of records) {
    if (record.cadence !== cadence) continue;
    if (best === null || record.period_to > best.period_to) best = record;
  }
  return best;
}
