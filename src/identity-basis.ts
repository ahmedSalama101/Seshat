// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * How strong the identity behind a reference is, said out loud (SPEC §12.24).
 *
 * With `did:web` resolvable (§12.22), a passport can name a party whose identity rests on a domain
 * rather than on a hash. Those are not the same strength, and a verdict that reads the same for both is
 * a verdict that lets a reader assume the stronger one:
 *
 *   - a **self-certifying** identifier (`did:seshat`) is a hash of the subject's own entropy. Nothing
 *     outside the identifier has to be trusted to know that the party holding the key is the party the
 *     identifier names, which is what makes the offline promise possible.
 *   - a **domain-backed** identifier (`did:web`) is a name on the web. It is as good as whoever answers
 *     for that domain at the moment you ask, and it can be re-pointed tomorrow by someone who controls
 *     the name. That is a legitimate thing for a partner to be, and it is not the same thing.
 *
 * This module answers one question about a DID string, and the verdict says which references in a
 * passport fall on which side. It is a label, not a policy: nothing here refuses a passport, because
 * the papers do not say a domain-backed party is unacceptable, and a verifier that wants to refuse one
 * has the label to do it with.
 */

export type IdentityBasis = "self-certifying" | "domain-backed" | "unknown";

export interface BasisReading {
  did: string;
  basis: IdentityBasis;
  /** What that means for a reader, in one line. */
  detail: string;
}

/**
 * Which basis a DID string rests on.
 *
 * `did:key` is self-certifying too, for the same reason `did:seshat` is: the identifier is the key.
 * Anything else is `unknown`, which is a fact worth stating rather than rounding to one of the two.
 */
export function identityBasis(did: string): BasisReading {
  if (typeof did !== "string" || did.length === 0) {
    return { did, basis: "unknown", detail: "no identifier" };
  }
  if (did.startsWith("did:seshat:")) {
    return {
      did,
      basis: "self-certifying",
      detail: "did:seshat is a hash of the subject's own entropy, so the identifier itself says who holds the key",
    };
  }
  if (did.startsWith("did:key:")) {
    return { did, basis: "self-certifying", detail: "did:key is the public key itself, so nothing outside it has to be trusted" };
  }
  if (did.startsWith("did:web:")) {
    return {
      did,
      basis: "domain-backed",
      detail: "did:web is a name on the web: it is as good as whoever answers for that domain at the moment you ask, and the name can be re-pointed",
    };
  }
  return { did, basis: "unknown", detail: "this identifier's method is neither self-certifying nor domain-backed as far as this verifier knows" };
}

/** The distinct identifiers named by a list, in the order they first appear. */
export function distinct(dids: readonly string[]): string[] {
  return [...new Set(dids.filter((did) => typeof did === "string" && did.length > 0))];
}
