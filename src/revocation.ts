// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Static revocation lists.
 *
 * v0 has no network and no registry, so revocation is a file the verifier chooses to
 * trust: a signed-out list of revoked credential ids and DIDs. The verifier's list is
 * the authority, never the credential's own `revocation_status` field.
 */

export const REVOCATION_LIST_TYPE = "SeshatRevocationList2026";

export interface RevocationEntry {
  /** Credential id (`jti`) that is revoked. Use "" when only a DID is revoked. */
  id: string;
  /** Subject DID whose passports are revoked. Use "" when only one credential is. */
  did: string;
  reason: string;
  revoked_at: string;
  /** Who asserted the revocation. Free text in v0. */
  issuer?: string;
}

export interface RevocationList {
  type: typeof REVOCATION_LIST_TYPE;
  id: string;
  updated: string;
  entries: RevocationEntry[];
}

export class RevocationListError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RevocationListError";
  }
}

export function emptyRevocationList(now: Date = new Date(), id = "urn:seshat:revocation:list"): RevocationList {
  return { type: REVOCATION_LIST_TYPE, id, updated: now.toISOString(), entries: [] };
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

/** Parse and validate a revocation list document. */
export function parseRevocationList(value: unknown): RevocationList {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new RevocationListError("revocation list must be a JSON object");
  }
  const doc = value as Record<string, unknown>;
  if (doc.type !== REVOCATION_LIST_TYPE) {
    throw new RevocationListError(`revocation list type must be ${REVOCATION_LIST_TYPE}`);
  }
  if (!isString(doc.id) || doc.id.length === 0) {
    throw new RevocationListError("revocation list id must be a non-empty string");
  }
  if (!isString(doc.updated) || Number.isNaN(Date.parse(doc.updated))) {
    throw new RevocationListError("revocation list updated must be an ISO-8601 date-time");
  }
  if (!Array.isArray(doc.entries)) {
    throw new RevocationListError("revocation list entries must be an array");
  }
  const entries = doc.entries.map((raw, i): RevocationEntry => {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new RevocationListError(`entries[${i}] must be an object`);
    }
    const entry = raw as Record<string, unknown>;
    if (!isString(entry.id) || !isString(entry.did)) {
      throw new RevocationListError(`entries[${i}] needs string id and did`);
    }
    if (entry.id.length === 0 && entry.did.length === 0) {
      throw new RevocationListError(`entries[${i}] must name a credential id or a did`);
    }
    if (!isString(entry.reason)) {
      throw new RevocationListError(`entries[${i}].reason must be a string`);
    }
    if (!isString(entry.revoked_at) || Number.isNaN(Date.parse(entry.revoked_at))) {
      throw new RevocationListError(`entries[${i}].revoked_at must be an ISO-8601 date-time`);
    }
    const out: RevocationEntry = {
      id: entry.id,
      did: entry.did,
      reason: entry.reason,
      revoked_at: entry.revoked_at,
    };
    if (isString(entry.issuer)) out.issuer = entry.issuer;
    return out;
  });
  return { type: REVOCATION_LIST_TYPE, id: doc.id, updated: doc.updated, entries };
}

export interface RevocationVerdict {
  revoked: boolean;
  entry: RevocationEntry | null;
  detail: string;
}

/** Does this list revoke the given credential id or subject DID? */
export function checkRevocation(
  list: RevocationList,
  subject: { credentialId: string; did: string },
): RevocationVerdict {
  const byCredential = list.entries.find((e) => e.id !== "" && e.id === subject.credentialId);
  if (byCredential) {
    return {
      revoked: true,
      entry: byCredential,
      detail: `credential ${subject.credentialId} is revoked (${byCredential.reason}, ${byCredential.revoked_at})`,
    };
  }
  const byDid = list.entries.find((e) => e.did !== "" && e.did === subject.did);
  if (byDid) {
    return {
      revoked: true,
      entry: byDid,
      detail: `subject ${subject.did} is revoked (${byDid.reason}, ${byDid.revoked_at})`,
    };
  }
  return { revoked: false, entry: null, detail: "not present in the revocation list" };
}

/** Append an entry, replacing any previous entry for the same credential id or DID. */
export function addRevocation(
  list: RevocationList,
  entry: RevocationEntry,
): RevocationList {
  const entries = list.entries.filter(
    (e) => !((entry.id !== "" && e.id === entry.id) || (entry.did !== "" && e.did === entry.did)),
  );
  entries.push(entry);
  return { ...list, updated: new Date().toISOString(), entries };
}
