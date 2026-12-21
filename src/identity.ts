// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { keyTypeFor, roleOfFragment } from "./didseshat.js";
import { signRotation, type RotationEntry } from "./rotation.js";
import { newKeyPair } from "./keys.js";
import { PassportError } from "./issue.js";
import type { AgentKeyPair, AnyKeyRole, C1CoreIdentity, KeyRecord, KeyRole, KeyRotation } from "./types.js";

/**
 * Find a key by id in the archive, current or retired.
 *
 * `includeRetired` is false by default, and that is the point: a key whose `active_until` has
 * passed is not a key this DID still speaks with, so nothing that resolves a key for a signature,
 * a proof or a DID document may use it. Retirement is written by `rotateKey` and read here, which
 * is the one place every verifier goes through (SECURITY-REVIEW-CRYPTO-STATE 1).
 *
 * `at` is the moment the caller is judging from; the default is now.
 */
export function findKey(
  c1: C1CoreIdentity,
  keyId: string,
  /**
   * `at` is the instant the key has to have been current at, and it is required: a default of "the
   * wall clock" made every caller that did not think about it judge a signature by when the
   * verifier happens to run, which refuses everything a rotated key ever signed and makes a test
   * pass or fail depending on the machine's date (SECURITY-REVIEW-OPS, docs-versus-code lens 2).
   */
  options: { at: Date; includeRetired?: boolean },
): KeyRecord | null {
  const { byId, duplicates } = archiveIndex(c1);
  // One id, two entries: this verifier cannot say which one a signature was meant to be checked
  // against, so it says no rather than picking one (tenth pass).
  if (duplicates.includes(keyId)) return null;
  const record = byId.get(keyId) ?? null;
  if (record === null) return null;
  if (options.includeRetired) return record;
  return keyRefusal(c1, keyId, options) === null ? record : null;
}

/**
 * The archive as one index, with the rule that makes it usable: a `key_id` names one entry.
 *
 * Two entries with the same id gave two answers to the same question - `findKey` took the first by
 * id, `currentKey` the first of a role that was still current - so one signed artefact read two
 * ways in the field that decides which key a signature is checked against (tenth pass). Every
 * resolver in the library goes through this index now, and a duplicate is reported rather than
 * resolved.
 */
export function archiveIndex(c1: C1CoreIdentity): { byId: Map<string, KeyRecord>; duplicates: string[] } {
  const byId = new Map<string, KeyRecord>();
  const duplicates = new Set<string>();
  for (const entry of c1.key_archive ?? []) {
    if (typeof entry.key_id !== "string") continue;
    if (byId.has(entry.key_id)) duplicates.add(entry.key_id);
    else byId.set(entry.key_id, entry);
  }
  return { byId, duplicates: [...duplicates] };
}

/** Why a key cannot be used at an instant, or null when it can. */
export interface KeyRefusal {
  reason: "missing" | "retired" | "revoked" | "duplicate" | "ambiguous" | "not-yet-active";
  /** The instant the key stopped being usable, for `retired` and `revoked`. */
  at: string | null;
}

/**
 * Why this key cannot be used at `at`, in the terms the caller has to report it.
 *
 * Two ways a key stops being usable, and they are different facts: `active_until` is a scheduled
 * retirement and `revoked_at` is a key the DID has disowned. Both are read here, in the one place
 * every verifier resolves a key, because `revoked_at` was validated by the schema and read by
 * nothing: a key marked revoked with no replacement signed for ever (ninth pass).
 *
 * Neither is retroactive: a signature made before the instant still resolves, which is why the
 * comparison is against the moment the caller is judging from rather than the wall clock.
 */
export function keyRefusal(
  c1: C1CoreIdentity,
  keyId: string,
  options: { at: Date },
): KeyRefusal | null {
  const { byId, duplicates } = archiveIndex(c1);
  if (duplicates.includes(keyId)) {
    return { reason: "duplicate", at: null };
  }
  const record = byId.get(keyId);
  if (record === undefined) return { reason: "missing", at: null };
  const at = options.at.getTime();
  // A key that is not yet active cannot have signed anything: the archive's lower bound matters as
  // much as its upper ones, or a key that only starts in December can vouch for a November instant.
  if (record.active_from !== null && record.active_from !== undefined) {
    const activeFrom = Date.parse(record.active_from);
    // `at` is a NumericDate in whole seconds, and `active_from` carries milliseconds. A key created
    // at 11:00:00.412 is active for the instant a signature records as 11:00:00, so the comparison
    // runs to the end of the second `at` names rather than to its first millisecond.
    if (!Number.isNaN(activeFrom) && activeFrom > at + 999) {
      return { reason: "not-yet-active", at: record.active_from };
    }
  }
  // A record with no `active_until` is current. Absent and null mean the same thing here, and a
  // card written by another implementation may simply omit the field: treating a missing field as
  // "retired at an unreadable time" would refuse every key in it.
  if (record.active_until !== null && record.active_until !== undefined) {
    const retiredAt = Date.parse(record.active_until);
    if (!Number.isNaN(retiredAt) && retiredAt <= at) {
      return { reason: "retired", at: record.active_until };
    }
  }
  if (record.revoked_at !== null && record.revoked_at !== undefined) {
    const revokedAt = Date.parse(record.revoked_at);
    if (!Number.isNaN(revokedAt) && revokedAt <= at) {
      return { reason: "revoked", at: record.revoked_at };
    }
  }
  return null;
}

/** One line a verifier can print: why this key cannot be used at this instant. */
export function describeKeyRefusal(keyId: string, refusal: KeyRefusal, did: string): string {
  switch (refusal.reason) {
    case "missing":
      return `key ${keyId} is not in ${did}'s key archive`;
    case "retired":
      return `key ${keyId} was retired at ${String(refusal.at)}, so it is not a key ${did} speaks with at that instant`;
    case "not-yet-active":
      return `key ${keyId} only becomes active at ${String(refusal.at)}, so it cannot have signed anything before then`;
    case "revoked":
      return `key ${keyId} was revoked at ${String(refusal.at)}, so it is not a key ${did} speaks with after that`;
    case "duplicate":
      return `key ${keyId} appears more than once in ${did}'s archive, so there is no single key a signature could be checked against`;
    case "ambiguous":
      return `${did}'s archive names more than one current key for the role ${keyId}, so there is no single key that role speaks with`;
  }
}

/**
 * The instant a credential was signed, from its `iat`. A credential with no usable `iat` is judged
 * as if it were signed now, which is the strict reading: a key retired since then is not accepted,
 * and every other check refuses the credential for the missing claim anyway.
 */
export function instantOf(iat: unknown): Date {
  return typeof iat === "number" && Number.isFinite(iat) ? new Date(iat * 1000) : new Date();
}

/** The key of a role that is current (no active_until). */
export function currentKey(c1: C1CoreIdentity, role: AnyKeyRole): KeyRecord | null {
  const current = c1.key_archive.filter(
    (entry) =>
      entry.role === role &&
      entry.active_until === null &&
      (entry.revoked_at === null || entry.revoked_at === undefined),
  );
  // A role named twice as current is two answers to "which key does this role speak with", and
  // picking the first was how one artefact read two ways (tenth pass). Fail closed instead.
  return current.length === 1 ? (current[0] as KeyRecord) : null;
}

/** Highest generation used so far for a role, so a new key never reuses an id. */
function latestGeneration(c1: C1CoreIdentity, role: AnyKeyRole): number {
  let max = 0;
  for (const entry of c1.key_archive) {
    if (entry.role !== role) continue;
    const generation = Number(entry.key_id.split("-")[1]);
    if (Number.isInteger(generation) && generation > max) max = generation;
  }
  return max;
}

export interface RotateOptions {
  c1: C1CoreIdentity;
  role: AnyKeyRole;
  /**
   * The key that authorises this rotation: the current assertion key (R-033), or the recovery key
   * when the assertion key is lost. Nothing else authorises a rotation.
   */
  assertionKey: AgentKeyPair;
  now?: Date;
  reason?: string;
  /** Injected by tests so the new key is reproducible. */
  newKey?: AgentKeyPair;
}

export interface RotationResult {
  /** The updated C1 payload: DID unchanged, one key replaced, history extended. */
  c1: C1CoreIdentity;
  /** The new key. The caller must persist it; the old one stays in the archive. */
  newKey: AgentKeyPair;
}

/**
 * Rotate one key. The DID does not move (R-008), the retired key stays in the archive so
 * signatures it made still verify, and the rotation is recorded against the assertion key
 * that authorised it.
 */
export function rotateKey(options: RotateOptions): RotationResult {
  const now = options.now ?? new Date();
  const rotatedAt = now.toISOString();

  // An assertion key authorises a rotation (R-033). A recovery key may authorise one too, and only
  // that: it exists so an agent whose assertion key is lost can be recovered, and every other
  // signing path refuses it by name (SPEC §3).
  if (options.assertionKey.role !== "assertion" && options.assertionKey.role !== "recovery") {
    throw new PassportError(
      `a rotation must be authorised by an assertion or recovery key, got a ${options.assertionKey.role} key`,
    );
  }
  // A recovery key signs one thing: getting the assertion key back. Rotating anything else with it
  // would make it a general-purpose authority, which is the one thing SPEC §3 says it is not.
  if (options.assertionKey.role === "recovery" && options.role !== "assertion") {
    throw new PassportError(
      `a recovery key rotates the assertion key and nothing else, and this is a ${options.role} rotation`,
    );
  }

  const previous = currentKey(options.c1, options.role);
  if (!previous) {
    throw new PassportError(`there is no current ${options.role} key to rotate`);
  }
  // The authorising key has to be one this DID still holds. A revoked key authorises nothing,
  // recovery key included: revoking the recovery key is how a leaked one is taken out of service.
  const authorisingRecord = options.c1.key_archive.find((entry) => entry.key_id === options.assertionKey.keyId);
  if (!authorisingRecord) {
    throw new PassportError(`${options.assertionKey.keyId} is not a key of this DID, so it cannot authorise a rotation`);
  }
  if (authorisingRecord.revoked_at !== null) {
    throw new PassportError(`${options.assertionKey.keyId} was revoked at ${authorisingRecord.revoked_at}, so it authorises nothing`);
  }
  // Rotating the assertion key means the authorising key is the one being retired.
  const authorisedBy = options.assertionKey.keyId;

  const newKey =
    options.newKey ?? newKeyPair(options.role, latestGeneration(options.c1, options.role) + 1);
  if (newKey.role !== options.role) {
    throw new PassportError(`injected key is for ${newKey.role}, not ${options.role}`);
  }

  const archive: KeyRecord[] = options.c1.key_archive.map((entry) =>
    entry.key_id === previous.key_id ? { ...entry, active_until: rotatedAt } : entry,
  );
  archive.push({
    key_id: newKey.keyId,
    role: newKey.role,
    type: keyTypeFor(newKey.role) as KeyRecord["type"],
    public_key_multibase: newKey.publicKeyMultibase,
    active_from: rotatedAt,
    active_until: null,
    revoked_at: null,
  });

  const cryptographic_keys = { ...options.c1.cryptographic_keys };
  if (options.role === "verification") {
    cryptographic_keys.verification_key = {
      type: "Ed25519VerificationKey2020",
      public_key_multibase: newKey.publicKeyMultibase,
    };
  } else if (options.role === "assertion") {
    cryptographic_keys.assertion_key = {
      type: "Ed25519VerificationKey2020",
      public_key_multibase: newKey.publicKeyMultibase,
    };
  } else if (options.role === "recovery") {
    cryptographic_keys.recovery_key = {
      type: "Ed25519VerificationKey2020",
      public_key_multibase: newKey.publicKeyMultibase,
    };
  } else {
    cryptographic_keys.key_agreement_key = {
      type: "X25519KeyAgreementKey2020",
      public_key_multibase: newKey.publicKeyMultibase,
    };
  }

  // The entry is signed by the key that authorised it, before it is put in the history: a rotation
  // that says `signed_by: recovery-1` carries a signature by that key, or it is not a recovery.
  const entry: RotationEntry = {
    key_id: previous.key_id,
    role: options.role,
    rotated_at: rotatedAt,
    previous_key_multibase: previous.public_key_multibase,
    new_key_multibase: newKey.publicKeyMultibase,
    signed_by: authorisedBy,
    reason: options.reason ?? (options.assertionKey.role === "recovery" ? "recovery" : "scheduled rotation"),
  };
  const signedEntry: KeyRotation = {
    ...entry,
    proof: { signature: signRotation(options.c1.did, entry, options.assertionKey) },
  };

  const c1: C1CoreIdentity = {
    ...options.c1,
    cryptographic_keys,
    key_archive: archive,
    key_rotation_history: [...options.c1.key_rotation_history, signedEntry],
    last_key_rotation: rotatedAt,
  };

  return { c1, newKey };
}

export interface RevokeKeyOptions {
  c1: C1CoreIdentity;
  /** The archive entry to take out of service. */
  keyId: string;
  now?: Date;
}

export interface RevokeKeyResult {
  c1: C1CoreIdentity;
}

/**
 * Take one key out of service (SPEC §3).
 *
 * The recovery key is the key this exists for: it is the one that cannot be rotated away by an
 * assertion key the agent no longer holds, so a leaked one has to be retired without disturbing the
 * others. Revoking is a change to C1, and only the subject signs C1, so the caller has to be the
 * subject with its verification key in hand - the same authority every other C1 change needs.
 *
 * A revoked key authorises nothing: `rotateKey` refuses it, and a rotation that claims it is
 * refused by `recoveryUse`. What revocation does not do is erase the signatures the key already
 * made; those are judged at the instant they were made, as every other signature in this protocol is.
 */
export function revokeKey(options: RevokeKeyOptions): RevokeKeyResult {
  const revokedAt = (options.now ?? new Date()).toISOString();
  const entry = options.c1.key_archive.find((candidate) => candidate.key_id === options.keyId);
  if (!entry) {
    throw new PassportError(`${options.keyId} is not a key of this DID, so there is nothing to revoke`);
  }
  if (entry.revoked_at !== null) {
    throw new PassportError(`${options.keyId} was already revoked at ${entry.revoked_at}`);
  }
  const archive: KeyRecord[] = options.c1.key_archive.map((candidate) =>
    candidate.key_id === options.keyId ? { ...candidate, revoked_at: revokedAt } : candidate,
  );
  const cryptographic_keys = { ...options.c1.cryptographic_keys };
  if (entry.role === "recovery") {
    // The published member goes with it: a C1 that still names a recovery key it has revoked says
    // two things at once, and a reader that only looks at `cryptographic_keys` would believe the
    // wrong one.
    delete cryptographic_keys.recovery_key;
  }
  return { c1: { ...options.c1, cryptographic_keys, key_archive: archive } };
}

/** The role a key id names, or null when the fragment is not a key id. */
export function roleForKeyId(keyId: string): AnyKeyRole | null {
  try {
    return roleOfFragment(keyId);
  } catch {
    return null;
  }
}
