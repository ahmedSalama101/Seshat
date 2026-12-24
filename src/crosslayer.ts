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
 * subject signs and the one the rest of the passport is bound to. Two rules:
 *
 *  - nothing a layer records as having happened to this agent may predate the identity's creation;
 *  - a field a layer uses to name another party by DID must carry a DID, in the layer's own terms,
 *    rather than a name that happens to look like an identifier;
 *  - no layer credential may be issued before the identity it belongs to existed, which is the
 *    credential's own `iat` and not only the dates inside its payload.
 *
 * The first rule caught the library's own samples when it was written: C2's assessment and C3's
 * certification were dated January and February while C1 said the identity was created in March.
 * The samples were wrong, not the rule, and they are fixed.
 *
 * It does not judge whether a layer's claims are true - whether the guild really assessed the agent,
 * whether an endorsement was meant - because that is what the issuer's signature and the verifier's
 * trusted issuers are for.
 */

import { isDid } from "./didseshat.js";
import { materializeSdLayer } from "./sdjwt-layer.js";
import type { LayerKey, PassportEnvelope } from "./types.js";

function recordOf(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function recordsIn(value: unknown): (Record<string, unknown> | null)[] {
  return Array.isArray(value) ? value.map(recordOf) : [];
}

/** A dated entry a layer carries, and the path that names it, for the message that reports it. */
interface DatedEntry {
  path: string;
  value: string;
}

/** Every date a layer records as something that happened to the agent. */
function datedEntries(layer: LayerKey, payload: unknown): DatedEntry[] {
  const entries: DatedEntry[] = [];
  const record = recordOf(payload);
  if (record === null) return entries;
  const add = (path: string, value: unknown) => {
    if (typeof value === "string" && !Number.isNaN(Date.parse(value))) entries.push({ path, value });
  };
  const listOf = (field: string) => recordsIn(record[field]);
  if (layer === "C2_technical_qualifications") {
    listOf("credentials").forEach((entry, index) => {
      add(`C2.credentials[${index}].assessment_date`, entry?.assessment_date);
    });
  }
  if (layer === "C3_security_record") {
    const certification = recordOf(record.agentHarm_certification);
    add("C3.agentHarm_certification.last_assessed", certification?.last_assessed);
  }
  if (layer === "C5_affiliations") {
    const fields: [string, string][] = [
      ["guild_memberships", "membership_since"],
      ["external_certifications", "issued_at"],
      ["peer_endorsements", "date"],
      ["strategic_partnerships", "since"],
    ];
    for (const [field, date] of fields) {
      listOf(field).forEach((entry, index) => {
        add(`C5.${field}[${index}].${date}`, entry?.[date]);
      });
    }
  }
  return entries;
}

/** Every field a layer uses to name another party by DID, with the path that names it. */
function didReferences(layer: LayerKey, payload: unknown): { path: string; value: unknown }[] {
  const references: { path: string; value: unknown }[] = [];
  const record = recordOf(payload);
  if (record === null) return references;
  const listOf = (field: string) => recordsIn(record[field]);
  if (layer === "C2_technical_qualifications") {
    listOf("credentials").forEach((entry, index) => {
      if (entry === null) return;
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
        if (entry === null) return;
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
  // Read through the same materialisation the verifier uses: a selective layer's claims live in its
  // disclosures, and decoding the issuer's JWT alone would compare a layer with most of its fields
  // missing - which is how this check used to pass over every SD-JWT layer without saying so.
  let c1: Record<string, unknown> | null;
  try {
    c1 = recordOf(materializeSdLayer(c1Credential).payload.layer);
  } catch {
    return problems;
  }
  if (typeof c1?.created_at !== "string" || Number.isNaN(Date.parse(c1.created_at))) return problems;
  const createdAt = Date.parse(c1.created_at);

  for (const [key, credential] of Object.entries(passport.credentials ?? {})) {
    if (typeof credential !== "string") continue;
    const layer = key as LayerKey;
    if (layer === "C1_core_identity") continue;
    let payload: unknown;
    try {
      payload = materializeSdLayer(credential).payload.layer;
    } catch {
      continue;
    }
    for (const entry of datedEntries(layer, payload)) {
      if (Date.parse(entry.value) < createdAt) {
        problems.push(
          `${entry.path} is ${entry.value}, which is before this identity was created (${c1.created_at}): a layer cannot record something that happened to the agent before the agent existed`,
        );
      }
    }
    // The credential's own instant, which nothing compared to the identity before this rule: a layer
    // signed before the agent existed is a layer about somebody else, whatever its payload dates say.
    const materialized = materializeSdLayer(credential);
    const issuedAt = typeof materialized.payload.iat === "number" ? materialized.payload.iat * 1000 : null;
    if (issuedAt !== null && issuedAt < createdAt) {
      problems.push(
        `${layer} was issued at ${new Date(issuedAt).toISOString()}, before this identity was created (${c1.created_at}): a credential cannot be signed about an agent that did not exist`,
      );
    }
    // Who C2 says issued the benchmark credential inside it, against who signed C2 (R-023). The
    // signature is the fact; a name inside a payload the signer wrote is a claim about somebody else.
    if (layer === "C2_technical_qualifications" && typeof materialized.payload.iss === "string") {
      const signer = materialized.payload.iss;
      recordsIn(recordOf(payload)?.credentials).forEach((entry, index) => {
        if (entry === null) return;
        const named = entry.issuer_did;
        if (typeof named !== "string" || named === signer) return;
        problems.push(
          `C2.credentials[${index}].issuer_did names ${named}, but C2 was issued by ${signer}: a credential carried inside C2 has to name the party that signed C2, or C2 is the agent's claim about that party rather than that party's credential`,
        );
      });
    }
    for (const reference of didReferences(layer, payload)) {
      if (!isDid(reference.value)) {
        problems.push(
          `${reference.path} is ${JSON.stringify(reference.value)} rather than a DID: this field requires a bare DID, not a DID URL`,
        );
      }
    }
  }
  return problems;
}
