// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The disclosure policy: three named sets per layer, and one of them is never disclosed (R-043).
 *
 * The paper asks for ⟨F_public, F_selective, F_private, R_claims⟩, and the build had two mechanisms
 * that reached the same place from different directions - field-level SD-JWT presentations (SPEC §19)
 * and a tier commitment that hides which client did the work (SPEC §13) - but no named sets. That is
 * the gap this module closes: a claim is in exactly one of three sets, and the set decides what may
 * leave.
 *
 *   - **public** - the claim is in the credential in the clear and a presentation cannot withhold it.
 *     It is what the layer is for: an agent's DID, its name, its capabilities.
 *   - **selective** - the claim is disclosable, and the holder chooses. Everything a relying party
 *     might reasonably need, and nothing that names a third party.
 *   - **private** - client data and contract details. **Never disclosed**, and the presentation path
 *     refuses a request for one rather than quietly dropping it: a silent drop teaches the holder
 *     that the disclosure worked.
 *
 * The table is deliberately small and readable. A policy that named every field would be a second
 * schema to keep in step with the first, and the one thing it must never get wrong - which fields
 * name a third party - is exactly what it names here.
 */

import { PassportError } from "./issue.js";
import type { LayerKey } from "./types.js";

/** The three sets, in the paper's order. */
export const DISCLOSURE_SETS = ["public", "selective", "private"] as const;
export type DisclosureSet = (typeof DISCLOSURE_SETS)[number];

/**
 * The claims that are private, per layer, with why each one is.
 *
 * Every entry here names a third party or an agreement with one. A claim that does neither belongs
 * in the selective set, where the holder can still choose to withhold it - private is for what the
 * protocol must refuse to disclose even when the holder asks.
 */
export const PRIVATE_CLAIMS: Partial<Record<LayerKey, readonly { claim: string; why: string }[]>> = {
  C2_technical_qualifications: [
    { claim: "legal_compliance", why: "regulatory certificates and professional authorisations name the bodies that issued them" },
    { claim: "federated_learning_policy", why: "the domains an agent shares gradients for are a contract term with its clients" },
  ],
  C4_economic_reputation: [
    { claim: "client_commitments", why: "which clients an agent has committed to is client data" },
    { claim: "trust_network", why: "bilateral trust pairs name the counterparties, and a counterparty did not agree to be named" },
  ],
  C5_affiliations: [
    { claim: "external_certifications", why: "a certification names its issuer and the terms it was issued under" },
  ],
  C7_live_operational: [
    { claim: "cognitive_partnership", why: "the human-review record is about the professional who owns the agent, not about the agent" },
  ],
};

/**
 * The claims that are public, per layer: the ones a presentation cannot withhold because the layer
 * is about them. Anything not listed here or as private is selective.
 */
export const PUBLIC_CLAIMS: Partial<Record<LayerKey, readonly string[]>> = {
  C1_core_identity: ["did", "agent_name", "agent_version", "creator_did", "cryptographic_keys"],
  C2_technical_qualifications: ["declared_capabilities", "declared_limitations", "base_model_disclosure"],
  C3_security_record: ["gratis_score_current", "guard_score_current", "agentHarm_certification"],
  C4_economic_reputation: ["mizan_reputation_score", "reputation_tier"],
  C5_affiliations: ["guild_memberships", "peer_endorsements", "strategic_partnerships"],
  C6_scientific_record: ["science_certification", "contributions", "hypotheses_verified", "hypotheses_refuted"],
  C7_live_operational: ["timestamp", "availability", "current_load", "available_capacity", "current_sla"],
};

/** Which set a claim belongs to. A claim the tables do not name is selective. */
export function disclosureSetFor(layer: LayerKey, claim: string): DisclosureSet {
  if ((PRIVATE_CLAIMS[layer] ?? []).some((entry) => entry.claim === claim)) return "private";
  if ((PUBLIC_CLAIMS[layer] ?? []).includes(claim)) return "public";
  return "selective";
}

/** Why a claim is private, or null when it is not. */
export function whyPrivate(layer: LayerKey, claim: string): string | null {
  return (PRIVATE_CLAIMS[layer] ?? []).find((entry) => entry.claim === claim)?.why ?? null;
}

/** Every claim in one set for one layer. */
export function claimsInSet(layer: LayerKey, set: DisclosureSet): string[] {
  if (set === "private") return (PRIVATE_CLAIMS[layer] ?? []).map((entry) => entry.claim);
  if (set === "public") return [...(PUBLIC_CLAIMS[layer] ?? [])];
  return [];
}

/**
 * Refuse a disclosure request that reaches into the private set.
 *
 * Refused rather than dropped: a holder that asks for a private claim and gets a presentation without
 * it has been told the disclosure worked, which is the opposite of the rule. The message names the
 * claim, the layer and why it is private, so the caller learns the boundary instead of guessing at it.
 */
export function refusePrivateDisclosure(layer: LayerKey, claim: string): void {
  const why = whyPrivate(layer, claim);
  if (why === null) return;
  throw new PassportError(
    `${layer}.${claim} is in the private set and is never disclosed: ${why}`,
    ["present the commitment (SPEC §13) or nothing at all; a private claim is not the holder's to disclose"],
  );
}

/** Refuse every private claim in a request, naming the first one that is private. */
export function refusePrivateDisclosures(layer: LayerKey, claims: readonly string[]): void {
  for (const claim of claims) refusePrivateDisclosure(layer, claim);
}
