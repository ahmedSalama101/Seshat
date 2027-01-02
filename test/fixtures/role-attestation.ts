// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry attestations a verifier needs before a layer's role counts for anything.
 *
 * A layer credential names an `issuer_role`, and that string is the signer's claim about itself. What
 * makes it `role-attested` is the registry that holds the signing DID saying it is registered in that
 * role, in the JWS served with the DID's card. Tests that assert `role-attested` therefore have to
 * supply one; this builds them, with one registry identity per call so the cards and the attestations
 * share a key.
 */

import {
  generateAgentIdentity,
  issueLayerCredential,
  issueRegistryAttestation,
  LAYER_KEYS,
  decodeLayerCredential,
  SAMPLE_SCRIBE,
  sampleC1,
  type AgentIdentity,
  type IssuerRole,
  type PassportEnvelope,
} from "../../src/index.js";

export interface RoleAttestations {
  roleAttestations: Record<string, { attestation: string; registryCard: string }>;
  /** The registry that signed them, and the card its signature is checked against. */
  registry: AgentIdentity;
  registryCard: string;
}

/** A registry's card: its own C1, the artefact that names the key its attestations are checked with. */
export async function registryCardFor(registry: AgentIdentity, now: Date): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(registry, { ...SAMPLE_SCRIBE, name: "The Registry" }, now),
    subjectDid: registry.did,
    issuerDid: registry.did,
    issuerRole: "agent",
    issuerKey: registry.keys.verification,
    now,
  });
}

/** Attest that each DID is registered as `kind: issuer` in the role it is given. */
export async function registryAttesting(
  entries: readonly { did: string; role: IssuerRole | null }[],
  options: { now: Date; registry?: AgentIdentity },
): Promise<RoleAttestations> {
  const registry = options.registry ?? generateAgentIdentity();
  const registryCard = await registryCardFor(registry, options.now);
  const roleAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  for (const entry of entries) {
    roleAttestations[entry.did] = {
      attestation: await issueRegistryAttestation({
        registryDid: registry.did,
        registryKey: registry.keys.verification,
        did: entry.did,
        kind: "issuer",
        issuerRole: entry.role,
        now: options.now,
      }),
      registryCard,
    };
  }
  return { roleAttestations, registry, registryCard };
}

/**
 * The attestations for every third-party layer a passport carries, in the roles those layers claim.
 *
 * This is what a verifier gets from `card fetch` for each issuer: the registry's statement about that
 * DID. It reads the roles out of the passport so a test does not have to restate them.
 */
export async function roleAttestationsOfPassport(
  passport: PassportEnvelope,
  options: { now: Date; registry?: AgentIdentity },
): Promise<RoleAttestations> {
  const entries: { did: string; role: IssuerRole }[] = [];
  for (const layer of LAYER_KEYS) {
    const credential = passport.credentials[layer];
    if (typeof credential !== "string") continue;
    if (layer === "C1_core_identity") continue;
    const payload = decodeLayerCredential(credential);
    const role = payload.seshat?.issuer_role;
    if (typeof role !== "string") continue;
    entries.push({ did: payload.iss, role: role as IssuerRole });
  }
  return await registryAttesting(entries, options);
}
