// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The signature that authorises a key rotation (SPEC §3, §8.1).
 *
 * A rotation history entry used to say who authorised it in a string, `signed_by`, and nothing
 * checked that the key it named had signed anything. Anyone holding the assertion key could write
 * `signed_by: "recovery-1"` into a rotation it authorised itself, and the registry would then record
 * a recovery in its log that never happened - the one claim the recovery role exists to make
 * checkable.
 *
 * So a rotation carries a signature by the key that authorised it, over the entry itself. The
 * signature is a plain Ed25519 signature rather than a compact JWS because `rotateKey` is
 * synchronous and every caller depends on that; what it covers is the canonical JSON of the entry
 * together with the DID it belongs to, so an entry cannot be lifted into another DID's history.
 */

import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { canonicalize } from "./canonical.js";
import { multibaseToPublicKey } from "./didseshat.js";
import type { AgentKeyPair, KeyRotation } from "./types.js";

/** A rotation entry before it is signed: everything the signature covers. */
export type RotationEntry = Omit<KeyRotation, "proof">;

/** The DER header of an Ed25519 SubjectPublicKeyInfo, so a raw key can be used with node:crypto. */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * The bytes a rotation signature covers: the entry, the DID, and nothing else.
 *
 * `canonicalize` sorts keys, so the bytes do not depend on how the object was built.
 */
export function rotationStatement(did: string, entry: RotationEntry): Buffer {
  return Buffer.from(canonicalize({ did, ...entry }), "utf8");
}

/** Sign a rotation entry with the key that authorises it. */
export function signRotation(did: string, entry: RotationEntry, key: AgentKeyPair): string {
  const privateKey = createPrivateKey({ key: key.privateKeyJwk as unknown as Record<string, unknown>, format: "jwk" });
  return sign(null, rotationStatement(did, entry), privateKey).toString("base64url");
}

/**
 * Check a rotation's signature against a public key the caller already trusts.
 *
 * Returns false for anything unreadable rather than throwing: a rotation whose proof cannot be
 * checked is a rotation whose authorisation is not established, which is a fact about the evidence
 * and not an exception.
 */
export function verifyRotation(did: string, entry: KeyRotation, publicKeyMultibase: string): boolean {
  try {
    const { proof, ...rest } = entry;
    if (typeof proof !== "object" || proof === null || typeof proof.signature !== "string") return false;
    const { raw } = multibaseToPublicKey(publicKeyMultibase);
    const publicKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(raw)]),
      format: "der",
      type: "spki",
    });
    return verify(null, rotationStatement(did, rest), publicKey, Buffer.from(proof.signature, "base64url"));
  } catch {
    return false;
  }
}
