// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A signature is one party's word only when the key belongs to the party the object names (review finding 2).
 *
 * Six verifiers did the same four things: read `kid` from the header, resolve that key, check the
 * signature, and then trust `claims.iss` as written. Nothing compared the two. A resolver that knows more
 * than one party's key - which is what a DID resolver is - therefore let any party sign an object that
 * named any other party, and the verifier reported it as that party's word. The consent path reached
 * `consent: pass` inside `decideExecution` with a consent signed by the attacker's key.
 *
 * The rule is one line and it belongs in one place: the DID in `kid` must be `iss`. A `kid` that names no
 * DID cannot bind anything and is refused, because an object whose signer cannot be named is an object
 * whose issuer is a claim rather than a fact.
 */

/** The DID a key identifier names, or null when it names none. */
export function signerDidOf(kid: unknown): string | null {
  if (typeof kid !== "string" || kid.length === 0) return null;
  const hash = kid.indexOf("#");
  const did = hash === -1 ? kid : kid.slice(0, hash);
  return did.startsWith("did:") ? did : null;
}

/**
 * What is wrong with an object's issuer, or null when the key and the issuer are the same party.
 *
 * The reason names both, so a reader of a verdict sees whose key signed and whose name was claimed.
 */
export function issuerBinding(kid: unknown, iss: unknown): string | null {
  if (typeof iss !== "string" || iss.length === 0) return "the object names no issuer";
  const signer = signerDidOf(kid);
  if (signer === null) return `the key identifier ${JSON.stringify(kid)} names no DID, so the object's issuer is a claim and not a fact`;
  if (signer !== iss) return `the key belongs to ${signer}, and the object claims ${iss}: a signature by one party is not the word of another`;
  return null;
}
