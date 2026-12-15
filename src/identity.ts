// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { keyTypeFor, roleOfFragment } from "./didpangea.js";
import { newKeyPair } from "./keys.js";
import { PassportError } from "./issue.js";
import type { AgentKeyPair, C1CoreIdentity, KeyRecord, KeyRole } from "./types.js";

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
  const record = c1.key_archive.find((entry) => entry.key_id === keyId) ?? null;
  if (record === null) return null;
  if (options.includeRetired) return record;
  // A record with no `active_until` is current. Absent and null mean the same thing here, and a
  // card written by another implementation may simply omit the field: treating a missing field as
  // "retired at an unreadable time" would refuse every key in it.
  if (record.active_until === null || record.active_until === undefined) return record;
  const retiredAt = Date.parse(record.active_until);
  if (Number.isNaN(retiredAt)) return null;
  const at = options.at.getTime();
  return retiredAt <= at ? null : record;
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
export function currentKey(c1: C1CoreIdentity, role: KeyRole): KeyRecord | null {
  return c1.key_archive.find((entry) => entry.role === role && entry.active_until === null) ?? null;
}

/** Highest generation used so far for a role, so a new key never reuses an id. */
function latestGeneration(c1: C1CoreIdentity, role: KeyRole): number {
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
  role: KeyRole;
  /** The assertion key that authorises this rotation (R-033). */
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

  if (options.assertionKey.role !== "assertion") {
    throw new PassportError(
      `a rotation must be authorised by an assertion key, got a ${options.assertionKey.role} key`,
    );
  }

  const previous = currentKey(options.c1, options.role);
  if (!previous) {
    throw new PassportError(`there is no current ${options.role} key to rotate`);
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
  } else {
    cryptographic_keys.key_agreement_key = {
      type: "X25519KeyAgreementKey2020",
      public_key_multibase: newKey.publicKeyMultibase,
    };
  }

  const c1: C1CoreIdentity = {
    ...options.c1,
    cryptographic_keys,
    key_archive: archive,
    key_rotation_history: [
      ...options.c1.key_rotation_history,
      {
        key_id: previous.key_id,
        role: options.role,
        rotated_at: rotatedAt,
        previous_key_multibase: previous.public_key_multibase,
        new_key_multibase: newKey.publicKeyMultibase,
        signed_by: authorisedBy,
        reason: options.reason ?? "scheduled rotation",
      },
    ],
    last_key_rotation: rotatedAt,
  };

  return { c1, newKey };
}

/** The role a key id names, or null when the fragment is not a key id. */
export function roleForKeyId(keyId: string): KeyRole | null {
  try {
    return roleOfFragment(keyId);
  } catch {
    return null;
  }
}
