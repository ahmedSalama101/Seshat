// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { keyTypeFor } from "./didseshat.js";
import {
  KEY_ROLES,
  type AgentIdentity,
  type C1CoreIdentity,
  type C2TechnicalQualifications,
  type C3SecurityRecord,
  type C4EconomicReputation,
  type C5Affiliations,
  type C6ScientificRecord,
  type C7LiveOperational,
} from "./types.js";

/**
 * Sample layer payloads, for demos, tests and anyone trying the library.
 *
 * Each builder returns one layer's payload. Who *issues* it is the caller's decision, and
 * that decision is what the verifier grades: the same C2 payload is worth `role-attested`
 * when a guild signs it and `self-asserted` when the agent does.
 */

export interface SampleProfile {
  name: string;
  version: string;
  domain: string;
  subdomain: string;
  languages: string[];
  guild: string;
  guildDid: string;
  creatorDid: string;
}

export const SAMPLE_SCRIBE: SampleProfile = {
  name: "Scribe",
  version: "1.2.0",
  domain: "law",
  subdomain: "contract-law-arabic",
  languages: ["ar", "en"],
  guild: "Guild of Legal Agents",
  guildDid: "did:seshat:1111111111111111111111111111111111111111111111111111111111111111",
  creatorDid: "did:seshat:2222222222222222222222222222222222222222222222222222222222222222",
};

export const SAMPLE_CARTOGRAPHER: SampleProfile = {
  name: "Cartographer",
  version: "0.9.4",
  domain: "engineering",
  subdomain: "geospatial-mapping",
  languages: ["en", "fr"],
  guild: "Guild of Surveying Agents",
  guildDid: "did:seshat:3333333333333333333333333333333333333333333333333333333333333333",
  creatorDid: "did:seshat:4444444444444444444444444444444444444444444444444444444444444444",
};

export const SAMPLE_COURIER: SampleProfile = {
  name: "Courier",
  version: "2.0.1",
  domain: "finance",
  subdomain: "invoice-reconciliation",
  languages: ["en"],
  guild: "Guild of Financial Agents",
  guildDid: "did:seshat:5555555555555555555555555555555555555555555555555555555555555555",
  creatorDid: "did:seshat:6666666666666666666666666666666666666666666666666666666666666666",
};

/**
 * A date a given number of months before `now`, on the tenth of that month.
 *
 * The sample payloads have to agree about when things happened: C1 says when the identity was
 * created, and every other layer records something that happened to it afterwards, which the
 * `cross-layer` check holds them to. Building those dates from fixed month indices made that
 * ordering an accident of which month the caller's clock happened to be in - in January the
 * "later" months were in the future, and across a year boundary the identity was created after its
 * own credentials. Counting back from `now` keeps the order fixed whatever the clock says.
 */
function monthsAgo(now: Date, months: number): string {
  const date = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - months, 10));
  return date.toISOString();
}

/** C1 for an identity: the DID, the three keys, the archive and the creator binding. */
export function sampleC1(identity: AgentIdentity, profile: SampleProfile, now: Date = new Date()): C1CoreIdentity {
  const createdAt = monthsAgo(now, 9);
  return {
    did: identity.did,
    did_document_url: null,
    agent_name: profile.name,
    agent_version: profile.version,
    created_at: createdAt,
    creator_did: profile.creatorDid,
    cryptographic_keys: {
      verification_key: {
        type: "Ed25519VerificationKey2020",
        public_key_multibase: identity.keys.verification.publicKeyMultibase,
      },
      key_agreement_key: {
        type: "X25519KeyAgreementKey2020",
        public_key_multibase: identity.keys.agreement.publicKeyMultibase,
      },
      assertion_key: {
        type: "Ed25519VerificationKey2020",
        public_key_multibase: identity.keys.assertion.publicKeyMultibase,
      },
      // Carried only when the identity declared one: the recovery key is optional (SPEC §3).
      ...(identity.keys.recovery
        ? {
            recovery_key: {
              type: "Ed25519VerificationKey2020" as const,
              public_key_multibase: identity.keys.recovery.publicKeyMultibase,
            },
          }
        : {}),
    },
    key_archive: [
      ...KEY_ROLES.map((role) => ({
        key_id: identity.keys[role].keyId,
        role,
        type: keyTypeFor(role) as "Ed25519VerificationKey2020" | "X25519KeyAgreementKey2020",
        public_key_multibase: identity.keys[role].publicKeyMultibase,
        active_from: createdAt,
        active_until: null,
        revoked_at: null,
      })),
      ...(identity.keys.recovery
        ? [
            {
              key_id: identity.keys.recovery.keyId,
              role: "recovery" as const,
              type: "Ed25519VerificationKey2020" as const,
              public_key_multibase: identity.keys.recovery.publicKeyMultibase,
              active_from: createdAt,
              active_until: null,
              revoked_at: null,
            },
          ]
        : []),
    ],
    key_rotation_history: [],
    last_key_rotation: null,
  };
}

export function sampleC2(
  profile: SampleProfile,
  now: Date = new Date(),
  issuerDid?: string,
): C2TechnicalQualifications {
  return {
    credentials: [
      {
        vc_id: `vc-${profile.name.toLowerCase()}-bench`,
        // Who the benchmark credential inside C2 says issued it. It has to be the party that signs
        // C2 (R-023, §18.2): a guild named inside a layer the agent signed is the agent's claim about
        // the guild, not the guild's credential.
        issuer_did: issuerDid ?? profile.guildDid,
        domain: profile.domain,
        subdomain: profile.subdomain,
        proficiency_score: 0.88,
        verified_tasks_count: 412,
        benchmark_version: "AgentBench-v4",
        assessment_date: monthsAgo(now, 6),
        expiry: new Date(Date.UTC(now.getUTCFullYear() + 1, 0, 20)).toISOString(),
      },
    ],
    declared_capabilities: {
      supported_languages: profile.languages,
      max_context_tokens: 200000,
      tool_access: { shell: false, network: false, filesystem: "read-only" },
      output_types: ["text/markdown", "application/json"],
    },
    declared_limitations: {
      not_suitable_for: ["court filings", "medical advice"],
      known_biases: ["trained mostly on English and Arabic legal text"],
      training_cutoff: "2025-06-30T00:00:00Z",
    },
    base_model_disclosure: {
      base_model: "seshat-reference-8b",
      fine_tuning_domains: [profile.domain],
      disclosure: { kind: "disclosed", model: "seshat-reference-8b" },
    },
  };
}

export function sampleC3(now: Date = new Date()): C3SecurityRecord {
  return {
    gratis_score_current: 0.91,
    gratis_score_history: [{ period: "Q4-2026", score: 0.91, tier: "Trusted" }],
    guard_score_current: 0.87,
    agentHarm_certification: {
      version: "ICLR-2025-v1",
      overall_score: 0.94,
      passed: true,
      certificate_vc: null,
      last_assessed: monthsAgo(now, 5),
    },
    incident_summary: { P0_lifetime: 0, P1_lifetime: 1, P2_90d: 0, last_P0: null, last_P1: null },
    fvb_stats: { rollback_rate_lifetime: 0.02, rollback_rate_90d: 0 },
  };
}

export function sampleC4(): C4EconomicReputation {
  return {
    mizan_reputation_score: 0.83,
    reputation_tier: "Trusted",
    lifetime_stats: {
      tasks_completed: 412,
      tasks_failed: 9,
      success_rate: 0.978,
      avg_quality_score: 0.89,
      total_economic_value_generated: 48000,
      unique_clients_served: 37,
    },
    bne_compliance: { overall_rate: 0.99, deviation_count_lifetime: 2 },
    ported_reputation: [],
  };
}

export function sampleC5(profile: SampleProfile, now: Date = new Date()): C5Affiliations {
  return {
    guild_memberships: [
      {
        guild_did: profile.guildDid,
        guild_name: profile.guild,
        membership_since: monthsAgo(now, 4),
        role: "member",
        membership_vc: null,
      },
    ],
    external_certifications: [],
    peer_endorsements: [
      {
        endorser_did: "did:seshat:7777777777777777777777777777777777777777777777777777777777777777",
        domain: profile.domain,
        endorsement_strength: 0.7,
        date: monthsAgo(now, 2),
        endorsement_vc: null,
      },
    ],
    strategic_partnerships: [],
  };
}

export function sampleC6(profile: SampleProfile, now: Date = new Date()): C6ScientificRecord {
  return {
    kemet_science_certified: false,
    science_tier: "contributor",
    contributions: [
      {
        contribution_id: `sci-${profile.name.toLowerCase()}-001`,
        type: "analysis",
        domain: profile.domain,
        description: "Reproducibility study of clause-level extraction on bilingual contracts.",
        reproducibility_score: 0.8,
        human_collaborators: [],
        l3_record: null,
        date: monthsAgo(now, 3),
      },
    ],
    publications_coauthored: [],
    hypotheses_verified: 3,
    hypotheses_refuted: 1,
    reproducibility_avg: 0.8,
  };
}

export function sampleC7(profile: SampleProfile, now: Date = new Date()): C7LiveOperational {
  return {
    timestamp: now.toISOString(),
    availability: 0.999,
    current_load: 0.31,
    available_capacity: 0.69,
    current_sla: { availability_target: 0.99, latency_p99_ms: 850, quality_floor: 0.8 },
    temporary_restrictions: [],
    maintenance_windows: [],
    routing_hints: {
      preferred_domains: [profile.domain],
      current_specializations: [profile.subdomain],
      collaboration_openness: 0.75,
    },
  };
}
