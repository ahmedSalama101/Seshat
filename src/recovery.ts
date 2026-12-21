// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The recovery key (SPEC §3).
 *
 * An agent may declare a fourth key at issuance whose only power is to authorise a rotation of the
 * assertion key. This module reads whether a passport's latest rotation was authorised that way, so
 * the registry can record it: a recovery that nobody can see afterwards is the thing the role exists
 * to prevent.
 */

import { decodeLayerCredential } from "./issue.js";
import { roleOfFragment } from "./didseshat.js";
import { verifyRotation } from "./rotation.js";
import type { C1CoreIdentity } from "./types.js";

export interface RecoveryUse {
  /** The recovery key that signed the rotation. */
  key_id: string;
  /** When the rotation it authorised happened. */
  rotated_at: string;
}

/**
 * The recovery-authorised rotation in a C1 credential, or null.
 *
 * Only the most recent rotation is reported: it is the one that produced the passport in front of
 * the reader, and an older recovery is already in the log entry of the registration that carried it.
 * A malformed or unreadable credential reports null; the caller's own verification is what refuses
 * it, and this must not be the place a bad passport is accepted.
 */
export function recoveryUse(c1Credential: string | null | undefined): RecoveryUse | null {
  if (typeof c1Credential !== "string") return null;
  try {
    const c1 = decodeLayerCredential(c1Credential).layer as C1CoreIdentity;
    const history = Array.isArray(c1.key_rotation_history) ? c1.key_rotation_history : [];
    const last = history[history.length - 1];
    if (!last || typeof last.signed_by !== "string") return null;
    const role = roleOfFragment(last.signed_by);
    if (role !== "recovery") return null;
    // A claim is not a use. The recovery key must have signed this entry, with the key the archive
    // says is its own, or the rotation was authorised by something else and merely labelled.
    const authorising = Array.isArray(c1.key_archive)
      ? c1.key_archive.find((entry) => entry.key_id === last.signed_by)
      : undefined;
    if (!authorising || typeof authorising.public_key_multibase !== "string") return null;
    if (!verifyRotation(c1.did, last, authorising.public_key_multibase)) return null;
    // A revoked key authorises nothing, but a rotation it signed before it was revoked still
    // happened: the signature is judged at the instant it was made, as every signature here is.
    const revokedAt = authorising.revoked_at;
    if (typeof revokedAt === "string" && revokedAt <= last.rotated_at) return null;
    return { key_id: last.signed_by, rotated_at: typeof last.rotated_at === "string" ? last.rotated_at : "" };
  } catch {
    return null;
  }
}
