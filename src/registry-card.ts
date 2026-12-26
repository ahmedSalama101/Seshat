// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A registry's card: its own C1 credential, checked on its own terms.
 *
 * This is the one piece of identity a `did:seshat` registry can prove about itself — that the
 * holder of the key listed in the card produced it. Everything else (that the DID is the
 * registry at this URL, that it is the one your anchor named) comes from the trust chain, which
 * lives in federation.ts. It is a separate module because the registration log needs the same
 * check to verify a signed tree head, and a log that imported federation would be a cycle.
 */

import { compactVerify } from "jose";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { describeKeyRefusal, findKey, instantOf, keyRefusal } from "./identity.js";
import { validateLayerPayload } from "./schema.js";
import { decodeCredentialHeader, decodeLayerCredential } from "./issue.js";
import type { C1CoreIdentity } from "./types.js";

export interface RegistryCard {
  did: string;
  /** The registry's own C1 credential, which is what its list signatures are checked against. */
  c1_credential: string;
  payload: C1CoreIdentity;
}

/**
 * Verify a registry's card on its own terms: it is a C1 credential a DID issued to itself, and
 * its signature checks out against a key in its own archive.
 *
 * That is all a `did:seshat` card can prove — that the holder of the key listed in it produced
 * it. Binding the DID to a host is the chain's job, not the card's.
 */
export async function verifyRegistryCard(
  credential: string,
  expectedDid?: string,
): Promise<{ valid: boolean; errors: string[]; card: RegistryCard | null }> {
  const errors: string[] = [];
  let payload: ReturnType<typeof decodeLayerCredential>;
  let header: Record<string, unknown>;
  try {
    payload = decodeLayerCredential(credential);
    header = decodeCredentialHeader(credential);
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : "unreadable card"], card: null };
  }
  if (header.alg !== "EdDSA" || typeof header.kid !== "string") {
    errors.push("a registry card must be a compact JWS with alg=EdDSA and a kid");
  }
  if (payload.seshat?.layer !== "C1_core_identity") errors.push("a registry card must be a C1_core_identity credential");
  if (payload.iss !== payload.sub) errors.push("a registry card must be issued by the DID it describes");
  if (!isDidSeshat(payload.iss)) errors.push("a registry card must name a did:seshat identifier");
  if (expectedDid !== undefined && payload.iss !== expectedDid) {
    errors.push(`this card is for ${payload.iss}, not ${expectedDid}`);
  }

  const c1 = payload.layer as C1CoreIdentity;
  // The same validator the passport path uses. Without it the same bytes fail `validateLayerPayload`
  // and pass here, so a card could carry a key record whose role disagrees with its own id - which
  // is the field `findKey` and the work loop trust (INTEROP review 3, F4).
  if (errors.length === 0) {
    const validation = validateLayerPayload("C1_core_identity", payload.layer);
    if (!validation.ok) {
      errors.push(`the card's C1 payload is not valid: ${validation.issues.map((issue) => `${issue.path}: ${issue.message}`).join("; ")}`);
    }
  }
  if (errors.length === 0 && typeof header.kid === "string") {
    try {
      const { did, fragment } = parseKeyId(header.kid);
      if (did !== payload.iss) errors.push(`kid names ${did} but the card is issued by ${payload.iss}`);
      const record = findKey(c1, fragment, { at: instantOf(payload.iat) });
      if (!record) {
        const refusal = keyRefusal(c1, fragment, { at: instantOf(payload.iat) });
        errors.push(
          refusal === null
            ? `key ${fragment} is not usable for ${payload.iss}`
            : describeKeyRefusal(fragment, refusal, payload.iss),
        );
      } else {
        await compactVerify(credential, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
      }
    } catch (error) {
      errors.push(`card signature does not verify: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  if (errors.length > 0) return { valid: false, errors, card: null };
  return { valid: true, errors: [], card: { did: payload.iss, c1_credential: credential, payload: c1 } };
}

