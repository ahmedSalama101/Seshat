// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry's statement that this key and this status index belong to this identifier (R-003, R-009).
 *
 * `did:seshat` is `sha3-256(agent_entropy)`, which is the papers' own definition and is deliberately not a
 * commitment to a key: the identifier commits to entropy, the keys rotate, and the document that names the keys is
 * resolved rather than computed. That leaves a hole a verifier has to close rather than wish away - a passport
 * carries its own C1, so "the key in this passport signed this passport" is a statement the passport makes about
 * itself. Anyone can mint a DID and sign a C1 for it, and a revoked DID can sign a fresh C1 pointing at a status
 * index nobody revoked.
 *
 * The papers' answer is the registry: the identifier's home registry is what speaks for it. This module is that
 * sentence as a signed object. The registry signs the identifier, the verification key it is bound to, and the
 * status index it assigned, and a verifier that holds the registry's key can check all three without trusting the
 * passport about any of them.
 *
 * What this does not do: it does not make an unresolvable identifier trustworthy. A verifier with no pinned key for
 * the home registry cannot check the binding, and the honest answer there is `unknown` - not `valid`, and not a
 * guess at which registry might be right.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, duplicateMemberName } from "./canonical.js";
import { PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { keyIdFor } from "./didseshat.js";
import type { AgentKeyPair } from "./types.js";

/** What the registry says about one identifier. */
export interface RegistryBindingClaims {
  typ: "seshat-registry-binding";
  /** The identifier this statement is about. */
  did: string;
  /** The verification key the identifier is bound to, as the DID document publishes it. */
  verification_key_multibase: string;
  /** The key id that multibase belongs to, so a reader does not have to guess the fragment. */
  verification_key_id: string;
  /** The index the home registry assigned this identifier on its status list. */
  status_index: number;
  /** The status list the index belongs to. */
  status_list: string;
  /** The registry that issued this statement. */
  registry_did: string;
  issued_at: string;
  expires_at: string;
}

/** Issue one. Only the registry's own key can, which is the whole point. */
export async function issueRegistryBinding(options: {
  registryDid: string;
  registryKey: AgentKeyPair;
  did: string;
  verificationKeyMultibase: string;
  verificationKeyId: string;
  statusIndex: number;
  statusList: string;
  now?: Date;
  expiresAt: Date;
}): Promise<{ compact: string; claims: RegistryBindingClaims }> {
  if (options.registryKey.role !== "assertion" && options.registryKey.role !== "verification") {
    throw new PassportError(`a registry binding is signed by the registry's own key, got a ${options.registryKey.role} key`);
  }
  if (!Number.isInteger(options.statusIndex) || options.statusIndex < 0) {
    throw new PassportError(`a status index is a whole number from zero, got ${JSON.stringify(options.statusIndex)}`);
  }
  if (typeof options.verificationKeyMultibase !== "string" || options.verificationKeyMultibase === "") {
    throw new PassportError("a registry binding names the verification key it binds, and this one names none");
  }
  const now = options.now ?? new Date();
  if (options.expiresAt.getTime() <= now.getTime()) {
    throw new PassportError("a registry binding that expires before it is issued binds nothing");
  }
  const claims: RegistryBindingClaims = {
    typ: "seshat-registry-binding",
    did: options.did,
    verification_key_multibase: options.verificationKeyMultibase,
    verification_key_id: options.verificationKeyId,
    status_index: options.statusIndex,
    status_list: options.statusList,
    registry_did: options.registryDid,
    issued_at: now.toISOString(),
    expires_at: options.expiresAt.toISOString(),
  };
  const key = await signingKey(options.registryKey);
  // RFC 8785 canonical form, the same rule every other signed object in this project follows: one value, one
  // serialisation, so a signature over these claims cannot be read as a different statement by another parser.
  const compact = await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(options.registryDid, options.registryKey.keyId) })
    .sign(key);
  return { compact, claims };
}

/**
 * Check a binding against what the passport actually presents.
 *
 * Every mismatch is a refusal with its own name: the binding is about another identifier, it names another key than
 * the one the passport signs with, it covers another status index than the one the passport claims, it has expired,
 * or the registry's signature does not verify. A verifier that cannot tell those apart cannot tell an attack from a
 * stale passport.
 */
export async function verifyRegistryBinding(options: {
  compact: string;
  registryPublicJwk: Record<string, unknown>;
  did: string;
  verificationKeyMultibase: string;
  /** The index the passport presents. Omitted when the passport declares no status entry to compare against. */
  statusIndex?: number;
  /** The status list the passport points at. Omitted when it declares none. */
  statusList?: string;
  /** The home registry the passport names, so a binding signed by another registry is named rather than implied. */
  registryDid?: string;
  at: Date;
  /**
   * Clock skew allowed on `issued_at`, in seconds. Defaults to 60.
   *
   * A registry signs when it answers and the verifier dates its run when it started, so the two clocks are always a
   * little apart - the same allowance every other verifier in this project makes. Without it, an honest binding is
   * refused for being issued a millisecond after the run that reads it began.
   */
  clockSkewSeconds?: number;
}): Promise<{ valid: boolean; reasons: string[]; claims: RegistryBindingClaims | null }> {
  let claims: RegistryBindingClaims;
  try {
    const { payload } = await compactVerify(options.compact, options.registryPublicJwk, { algorithms: ["EdDSA"] });
    const text = new TextDecoder().decode(payload);
    // Two parsers, one statement: a payload that names a member twice is refused rather than read as whatever the
    // last one said (RFC 8785, the rule the rest of this project applies to signed bytes).
    const duplicate = duplicateMemberName(text);
    if (duplicate !== null) {
      return { valid: false, reasons: [`the binding names ${duplicate} twice in one object`], claims: null };
    }
    claims = JSON.parse(text) as RegistryBindingClaims;
    // And the bytes are the canonical form of what they say, so the signature covers one representation and not
    // whichever one a reader happens to reconstruct.
    if (canonicalize(claims) !== text) {
      return { valid: false, reasons: ["the binding's bytes are not its canonical form, so what was signed is ambiguous"], claims: null };
    }
  } catch (error) {
    return {
      valid: false,
      reasons: [`the registry's signature does not verify: ${error instanceof Error ? error.message : String(error)}`],
      claims: null,
    };
  }
  if (claims.typ !== "seshat-registry-binding") {
    return { valid: false, reasons: [`this is a ${JSON.stringify(claims.typ)}, not a registry binding`], claims: null };
  }
  const reasons: string[] = [];
  if (claims.did !== options.did) reasons.push(`this binding is about ${claims.did}, not ${options.did}`);
  if (claims.verification_key_multibase !== options.verificationKeyMultibase) {
    reasons.push("the passport signs with a key the registry has not bound to this identifier");
  }
  if (options.statusIndex !== undefined && claims.status_index !== options.statusIndex) {
    reasons.push(`the registry assigned index ${claims.status_index}, and this passport presents ${options.statusIndex}`);
  }
  // The index only means something against the list it was assigned on: a passport that keeps the index and swaps
  // the list would otherwise be checked against a list its bearer chose, and an all-zero list says everyone is fine.
  if (options.statusList !== undefined && claims.status_list !== options.statusList) {
    reasons.push(
      `the registry assigned index ${claims.status_index} on ${claims.status_list}, and this passport points at ${options.statusList}`,
    );
  }
  if (options.registryDid !== undefined && claims.registry_did !== options.registryDid) {
    reasons.push(`this binding was issued by ${claims.registry_did}, not by ${options.registryDid}`);
  }
  // A date that does not parse is not a date, and `NaN` comparisons are all false: a binding with `"expires_at": "soon"`
  // would otherwise pass every check by being unreadable. (F1, F5)
  const expiresAt = Date.parse(claims.expires_at);
  const issuedAt = Date.parse(claims.issued_at);
  if (!Number.isFinite(expiresAt)) {
    reasons.push(`the binding's expiry ${JSON.stringify(claims.expires_at)} is not a date`);
  } else if (options.at.getTime() >= expiresAt) {
    reasons.push(`the binding expired at ${claims.expires_at}`);
  }
  if (!Number.isFinite(issuedAt)) {
    reasons.push(`the binding's issue time ${JSON.stringify(claims.issued_at)} is not a date`);
  } else if (options.at.getTime() + (options.clockSkewSeconds ?? 60) * 1000 < issuedAt) {
    // A binding dated later than this run by more than the allowance is refused; a millisecond of skew is not a
    // forgery, and refusing it made every honest binding on the network path invalid.
    reasons.push(`the binding starts at ${claims.issued_at}, later than this verification`);
  }
  return { valid: reasons.length === 0, reasons, claims };
}
