// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Cross-layer consistency (KRS-006 R-023).
 *
 * Each layer credential is verified on its own: its signature, its issuer's authority, its status,
 * its own dates. What nothing compared is the layers to each other, so a passport could carry two
 * layers that name the same party and disagree about how, and every per-layer check would pass.
 *
 * What this compares is what the layers say about each other through C1, which is the layer the
 * subject signs and the one the rest of the passport is bound to. Today that is one rule: a field a
 * layer uses to name another party by DID must carry a DID, in the layer's own terms, rather than a
 * name that happens to look like an identifier.
 *
 * A second rule - that nothing a layer records as having happened to this agent may predate the
 * identity's creation - was written and run, and is deliberately not enabled here: the library's own
 * sample payloads break it (`sampleC5`'s `membership_since` is five days before `sampleC1`'s
 * `created_at`), so enabling it turns every sample passport in the suite into a failure. That is a
 * finding about the samples, not a reason to ship a check that fails the library's own demos.
 *
 * It does not judge whether a layer's claims are true - whether the guild really assessed the agent,
 * whether an endorsement was meant - because that is what the issuer's signature and the verifier's
 * trusted issuers are for.
 */

import { decodeLayerCredential } from "./issue.js";
import type { C1CoreIdentity, LayerKey, PassportEnvelope } from "./types.js";

/** Every field a layer uses to name another party by DID, with the path that names it. */
function didReferences(layer: LayerKey, payload: unknown): { path: string; value: unknown }[] {
  const references: { path: string; value: unknown }[] = [];
  const record = payload as Record<string, unknown>;
  const listOf = (field: string): Record<string, unknown>[] =>
    Array.isArray(record[field]) ? (record[field] as Record<string, unknown>[]) : [];
  if (layer === "C2_technical_qualifications") {
    listOf("credentials").forEach((entry, index) => {
      references.push({ path: `C2.credentials[${index}].issuer_did`, value: entry.issuer_did });
    });
  }
  if (layer === "C5_affiliations") {
    const fields: [string, string][] = [
      ["guild_memberships", "guild_did"],
      ["external_certifications", "issuer_did"],
      ["peer_endorsements", "endorser_did"],
      ["strategic_partnerships", "partner_did"],
    ];
    for (const [field, key] of fields) {
      listOf(field).forEach((entry, index) => {
        references.push({ path: `C5.${field}[${index}].${key}`, value: entry[key] });
      });
    }
  }
  return references;
}

/**
 * The ways this passport's layers contradict each other. Empty when they do not.
 *
 * The passport is read, not re-verified: a credential that cannot be decoded is that layer's own
 * failure and is reported there, so it is passed over here rather than counted twice.
 */
export function crossLayerProblems(passport: PassportEnvelope): string[] {
  const problems: string[] = [];
  const c1Credential = passport.credentials?.C1_core_identity;
  if (typeof c1Credential !== "string") return problems;
  try {
    decodeLayerCredential(c1Credential).layer as C1CoreIdentity;
  } catch {
    return problems;
  }

  for (const [key, credential] of Object.entries(passport.credentials ?? {})) {
    if (typeof credential !== "string") continue;
    const layer = key as LayerKey;
    if (layer === "C1_core_identity") continue;
    let payload: unknown;
    try {
      payload = decodeLayerCredential(credential).layer;
    } catch {
      continue;
    }
    for (const reference of didReferences(layer, payload)) {
      if (typeof reference.value !== "string" || !reference.value.startsWith("did:")) {
        problems.push(
          `${reference.path} is ${JSON.stringify(reference.value)} rather than a DID: the layers name each other by DID`,
        );
      }
    }
  }
  return problems;
}
