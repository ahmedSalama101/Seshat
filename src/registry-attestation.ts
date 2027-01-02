// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry's own statement about what a DID is, and the only thing that makes a role attested.
 *
 * A layer credential carries `seshat.issuer_role`, and until this module existed that string was the
 * whole of the evidence: a DID registered as an ordinary agent could sign C2 naming itself a guild,
 * and a verifier holding its card called the layer `role-attested`. The card said nothing about what
 * the registry had accepted the DID as, so there was nothing to check.
 *
 * The registry already decides this at registration - `kind` and `issuer_role` are in its record - so
 * it now says so in a form a verifier can check: a compact JWS signed with the registry's own
 * verification key, naming the DID and what it was registered as. A verifier reads it from the card
 * the registry serves, checks the signature against the registry's card, and only then calls a layer
 * `role-attested`. A card that carries no attestation, or one that names a different role, leaves the
 * layer `self-claimed-role`.
 *
 * What this does not do is say who the registry is: the attestation is worth what the verifier's
 * decision to hold that registry's card is worth, which is the same rule every other card follows.
 */

import { CompactSign, compactVerify, importJWK } from "jose";
import { publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { decodeLayerCredential } from "./issue.js";
import { verifyRegistryCard } from "./registry-card.js";
import type { AgentKeyPair, IssuerRole } from "./types.js";
import type { RegistryKind } from "./registry.js";

/** The `seshat.type` that marks this JWS as a registry's attestation and not a credential. */
export const REGISTRY_ATTESTATION_TYPE = "SeshatRegistryAttestation";

export interface RegistryAttestationPayload {
  /** The registry that is speaking. */
  iss: string;
  /** The DID it is speaking about. */
  sub: string;
  iat: number;
  seshat: {
    type: string;
    kind: RegistryKind;
    issuer_role: IssuerRole | null;
  };
}

/** Sign the registry's statement about one DID with the registry's own verification key. */
export async function issueRegistryAttestation(options: {
  registryDid: string;
  registryKey: AgentKeyPair;
  did: string;
  kind: RegistryKind;
  issuerRole: IssuerRole | null;
  now?: Date;
}): Promise<string> {
  const iat = Math.floor((options.now ?? new Date()).getTime() / 1000);
  const payload: RegistryAttestationPayload = {
    iss: options.registryDid,
    sub: options.did,
    iat,
    seshat: {
      type: REGISTRY_ATTESTATION_TYPE,
      kind: options.kind,
      issuer_role: options.issuerRole,
    },
  };
  const key = await importJWK(options.registryKey.privateKeyJwk, "EdDSA");
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: `${options.registryDid}#${options.registryKey.keyId}`,
    })
    .sign(key);
}

export interface RegistryAttestationVerdict {
  valid: boolean;
  errors: string[];
  /** The registry that signed, once its signature checks out. */
  registryDid: string | null;
  kind: RegistryKind | null;
  issuerRole: IssuerRole | null;
  issuedAt: number | null;
}

const refuse = (errors: string[]): RegistryAttestationVerdict => ({
  valid: false,
  errors,
  registryDid: null,
  kind: null,
  issuerRole: null,
  issuedAt: null,
});

/**
 * Check an attestation against the registry's card and the DID it claims to be about.
 *
 * The registry's card is the verifier's own choice of registry, so it is the key the signature is
 * checked with: an attestation nobody can be shown to have signed is not evidence, and the card is
 * the one artefact that names the registry's key. Every failure is returned rather than thrown - a
 * verifier that cannot read an attestation has a layer it cannot grade, which is a fact about the
 * evidence and not an exception.
 */
export async function verifyRegistryAttestation(
  attestation: string,
  options: { did: string; registryCard: string; now?: Date },
): Promise<RegistryAttestationVerdict> {
  let payload: RegistryAttestationPayload;
  let header: Record<string, unknown>;
  try {
    const decoded = decodeLayerCredential(attestation) as unknown as RegistryAttestationPayload;
    payload = decoded;
    header = JSON.parse(Buffer.from(attestation.split(".")[0] ?? "", "base64url").toString("utf8")) as Record<
      string,
      unknown
    >;
  } catch (error) {
    return refuse([`the attestation is not a readable compact JWS: ${error instanceof Error ? error.message : "?"}`]);
  }
  if (payload.seshat?.type !== REGISTRY_ATTESTATION_TYPE) {
    return refuse([`this JWS is not a registry attestation: seshat.type is ${JSON.stringify(payload.seshat?.type)}`]);
  }
  if (payload.sub !== options.did) {
    return refuse([`this attestation is about ${payload.sub}, not ${options.did}`]);
  }
  const cardVerdict = await verifyRegistryCard(options.registryCard, payload.iss);
  if (!cardVerdict.valid || cardVerdict.card === null) {
    return refuse([`the registry's card does not check out: ${cardVerdict.errors.join("; ")}`]);
  }
  if (header.alg !== "EdDSA" || typeof header.kid !== "string") {
    return refuse(["a registry attestation must be a compact JWS with alg=EdDSA and a kid"]);
  }
  const [kidDid, fragment] = [header.kid.slice(0, header.kid.indexOf("#")), header.kid.slice(header.kid.indexOf("#") + 1)];
  if (kidDid !== payload.iss) {
    return refuse([`the kid names ${kidDid} but the attestation is signed by ${payload.iss}`]);
  }
  const at = new Date((payload.iat ?? 0) * 1000);
  const record = findKey(cardVerdict.card.payload, fragment, { at });
  if (record === null) {
    return refuse([`key ${fragment} is not a key of ${payload.iss} at the time it signed`]);
  }
  try {
    await compactVerify(attestation, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch (error) {
    return refuse([`the attestation signature does not verify: ${error instanceof Error ? error.message : "?"}`]);
  }
  return {
    valid: true,
    errors: [],
    registryDid: payload.iss,
    kind: payload.seshat.kind,
    issuerRole: payload.seshat.issuer_role,
    issuedAt: typeof payload.iat === "number" ? payload.iat : null,
  };
}
