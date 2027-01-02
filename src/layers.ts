// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import type { IssuerRole, LayerKey, TrustLevel } from "./types.js";

/**
 * Who KRS-006 §3.1 says issues each layer. A credential that names an issuer role outside
 * this list for its layer is still accepted, but it cannot rise above `peer-attested`:
 * the role the paper assigns is what makes an attestation count for that layer.
 */
export const MANDATED_ROLES: Record<LayerKey, readonly IssuerRole[]> = {
  C1_core_identity: ["agent"],
  C2_technical_qualifications: ["guild", "platform"],
  C3_security_record: ["guard"],
  C4_economic_reputation: ["registry"],
  C5_affiliations: ["authorised-entity"],
  C6_scientific_record: ["science-guild"],
  C7_live_operational: ["network-monitor"],
};

/** The three layers Definition 3 requires from a party independent of the agent. */
export const STRONG_LAYERS = [
  "C2_technical_qualifications",
  "C3_security_record",
  "C4_economic_reputation",
] as const;

/**
 * Where each level sits. `self-claimed-role` sits with `peer-attested` on purpose: the signature is
 * real in both, and in neither of them does anyone but the signer say what role the signer holds.
 */
export const TRUST_RANK: Record<TrustLevel, number> = {
  "self-asserted": 0,
  "peer-attested": 1,
  "self-claimed-role": 1,
  "role-attested": 2,
};

/**
 * Derive a layer's trust level from the cryptographic relationship between issuer and
 * subject, plus whether the issuer claims the role the paper mandates for that layer.
 *
 * The relationship is the part that cannot be faked: `iss === sub` means the agent is
 * talking about itself, whatever role string the credential carries. What the role string buys is
 * `self-claimed-role` and no more: a verifier lifts the layer to `role-attested` only when the
 * registry that holds the signing DID attests that it is registered in that role.
 */
export function trustLevelFor(input: {
  layer: LayerKey;
  issuerDid: string;
  subjectDid: string;
  issuerRole: IssuerRole;
}): TrustLevel {
  if (input.issuerDid === input.subjectDid) return "self-asserted";
  return MANDATED_ROLES[input.layer].includes(input.issuerRole) ? "self-claimed-role" : "peer-attested";
}

/** True when `a` outranks `b`. */
export function trustOutranks(a: TrustLevel, b: TrustLevel): boolean {
  return TRUST_RANK[a] > TRUST_RANK[b];
}

/** Human wording for a trust level, used in reports. */
export function describeTrust(level: TrustLevel): string {
  switch (level) {
    case "self-asserted":
      return "self-asserted: the agent's own account of itself";
    case "peer-attested":
      return "attested by another party, but not in the role this layer requires";
    case "self-claimed-role":
      return "signed by another party that names itself the role this layer requires, with no registry vouching for that role";
    case "role-attested":
      return "attested by another party in the role this layer requires";
  }
}
