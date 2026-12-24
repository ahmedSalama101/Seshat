// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference guild: the issuance side of C2 (R-030, R-092).
 *
 * KRS-006 §4 says C2, technical qualifications, is issued by a guild or a platform after a benchmark,
 * and its onboarding lifecycle has an agent pass the guild's benchmarks and receive C2 before it is
 * ACTIVE. Until this module there was no issuer for C2 anywhere in the repository: every passport
 * carried a C2 the agent signed for itself, which is why `verifyPassport` could only ever say `weak`
 * and why `Strong()` - C2 to C4 from a party independent of the agent - was unreachable rather than
 * merely unverified.
 *
 * **What a reference guild proves, and what it does not.** It proves the path: an agent with only a
 * self-issued C1 presents itself, a guild applies a published policy to an assessment, and the C2 it
 * produces is signed by the guild's key rather than the agent's. It does not prove that any guild has
 * chartered anyone. The benchmark is a number the caller supplies, because running one is the guild's
 * business and this repository cannot run it; what the module can do is refuse an assessment that does
 * not meet the policy it publishes, and say which parts of the C2 it attested and which it merely
 * carried from the agent's own declaration.
 */

import { PassportError } from "./issue.js";
import { decodeLayerCredential } from "./issue.js";
import { declareSpecialisation } from "./specialisation.js";
import type {
  C1CoreIdentity,
  C2TechnicalQualifications,
  IsoDateTime,
  PassportEnvelope,
  TechnicalCredential,
} from "./types.js";

/** The policy a guild publishes, and applies to every charter the same way. */
export interface GuildPolicy {
  /** The benchmark versions this guild runs. An assessment against another version is not its assessment. */
  benchmarks: string[];
  /** The score an agent has to reach, between 0 and 1. */
  min_score: number;
  /** The verified task count below which a score is not evidence enough. */
  min_verified_tasks: number;
  /** How long a charter lasts, in days. */
  validity_days: number;
  /** How old an assessment may be when the charter is granted, in days. */
  max_assessment_age_days: number;
}

/** The guild's own identity for chartering: its DID and the policy it applies. */
export interface ReferenceGuild {
  did: string;
  policy: GuildPolicy;
}

/** What the guild was told about an agent's performance, and when. */
export interface GuildAssessment {
  benchmark_version: string;
  /** Between 0 and 1. */
  score: number;
  verified_tasks: number;
  /** RFC 3339. */
  assessed_at: IsoDateTime;
}

/** What the agent declares about itself, which the guild carries rather than checks. */
export type C2Declarations = Pick<
  C2TechnicalQualifications,
  "declared_capabilities" | "declared_limitations" | "base_model_disclosure"
>;

export interface CharterRequest {
  /** The passport the agent presents. It has to carry C1 - the agent's own claim about itself. */
  passport: PassportEnvelope;
  /** What the agent asks to be chartered for. */
  domain: string;
  subdomain?: string;
  /** What the guild was told about the agent's performance. */
  assessment: GuildAssessment;
  /** The agent's own declarations, carried into C2 as the agent stated them. */
  declarations: C2Declarations;
  /**
   * The lifecycle phase the charter declares the agent in (R-078). Required rather than defaulted: a
   * phase the guild guessed is a phase nobody stated.
   */
  lifecycle_phase: string;
  /** The moment the charter is granted, which the assessment's age is measured against. */
  now: Date;
}

export interface Charter {
  /** The C2 the guild is willing to sign for this agent. */
  c2: C2TechnicalQualifications;
  /** The one credential inside it that the guild is actually attesting. */
  credential: TechnicalCredential;
  /** What the guild checked, in words, so a reader can tell attestation from carriage. */
  attested: string[];
  /** What it took from the agent's declaration without checking. */
  carried: string[];
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** A guild with a DID and a policy. The DID is what a verifier reads the charter's issuer from. */
export function referenceGuild(options: { did: string; policy: GuildPolicy }): ReferenceGuild {
  const { did, policy } = options;
  if (typeof did !== "string" || did.length === 0) {
    throw new PassportError("a guild has to have a DID: it is the issuer a verifier reads off the charter");
  }
  if (!Array.isArray(policy.benchmarks) || policy.benchmarks.length === 0) {
    throw new PassportError("a guild has to name the benchmarks it runs: an assessment against nothing is not an assessment");
  }
  if (!(policy.min_score >= 0 && policy.min_score <= 1)) {
    throw new PassportError(`a guild's minimum score is stated between 0 and 1, got ${JSON.stringify(policy.min_score)}`);
  }
  if (!Number.isInteger(policy.min_verified_tasks) || policy.min_verified_tasks < 0) {
    throw new PassportError(
      `a guild's minimum verified task count is a whole number of at least 0, got ${JSON.stringify(policy.min_verified_tasks)}`,
    );
  }
  if (!Number.isInteger(policy.validity_days) || policy.validity_days <= 0) {
    throw new PassportError(`a charter's validity is a whole number of days above 0, got ${JSON.stringify(policy.validity_days)}`);
  }
  if (!Number.isInteger(policy.max_assessment_age_days) || policy.max_assessment_age_days < 0) {
    throw new PassportError(
      `a guild's assessment age limit is a whole number of days, got ${JSON.stringify(policy.max_assessment_age_days)}`,
    );
  }
  return { did, policy };
}

function refuse(reason: string): never {
  throw new PassportError(`the guild does not charter this agent: ${reason}`);
}

/**
 * Apply the guild's policy to one agent and produce the C2 it will sign.
 *
 * Every refusal names the rule it failed, because a charter refused without a reason is a charter an
 * agent cannot fix and a verifier cannot audit.
 */
export function charter(guild: ReferenceGuild, request: CharterRequest): Charter {
  const { passport, assessment, declarations, now } = request;

  // C1 first: the guild charters a DID, and a passport without C1 is not about one.
  const c1Jws = passport?.credentials?.C1_core_identity;
  if (typeof c1Jws !== "string" || c1Jws.length === 0) {
    refuse("the passport carries no C1, and a guild charters on the agent's own claim about itself");
  }
  let c1: C1CoreIdentity;
  try {
    c1 = decodeLayerCredential(c1Jws).layer as C1CoreIdentity;
  } catch {
    refuse("the passport's C1 cannot be read, so there is no DID to charter");
  }
  if (typeof c1.did !== "string" || c1.did.length === 0) {
    refuse("the passport's C1 names no DID");
  }
  if (typeof request.domain !== "string" || request.domain.trim().length === 0) {
    refuse("no domain was named: a charter is for a domain");
  }

  // The assessment, against the policy the guild published.
  if (!guild.policy.benchmarks.includes(assessment.benchmark_version)) {
    refuse(
      `the assessment is against ${JSON.stringify(assessment.benchmark_version)}, and this guild runs ${guild.policy.benchmarks.join(", ")}: another guild's benchmark is not this guild's assessment`,
    );
  }
  if (!(assessment.score >= 0 && assessment.score <= 1)) {
    refuse(`the score is ${JSON.stringify(assessment.score)}, and a proficiency score is stated between 0 and 1`);
  }
  if (assessment.score < guild.policy.min_score) {
    refuse(
      `the score is ${assessment.score}, below this guild's minimum of ${guild.policy.min_score}`,
    );
  }
  if (!Number.isInteger(assessment.verified_tasks) || assessment.verified_tasks < 0) {
    refuse(`the verified task count is ${JSON.stringify(assessment.verified_tasks)}, and a count is a whole number of at least 0`);
  }
  if (assessment.verified_tasks < guild.policy.min_verified_tasks) {
    refuse(
      `the agent has ${assessment.verified_tasks} verified task(s), below this guild's minimum of ${guild.policy.min_verified_tasks}: a score over too few tasks is not evidence`,
    );
  }
  const assessedAt = Date.parse(assessment.assessed_at);
  if (Number.isNaN(assessedAt)) {
    refuse(`the assessment date ${JSON.stringify(assessment.assessed_at)} is not an RFC 3339 timestamp`);
  }
  const ageMs = now.getTime() - assessedAt;
  if (ageMs < 0) {
    refuse("the assessment is dated after the moment the charter is granted");
  }
  if (ageMs > guild.policy.max_assessment_age_days * DAY_MS) {
    refuse(
      `the assessment is ${Math.floor(ageMs / DAY_MS)} days old, and this guild accepts one up to ${guild.policy.max_assessment_age_days} days old`,
    );
  }

  const expiry = new Date(assessedAt + guild.policy.validity_days * DAY_MS).toISOString();
  const credential: TechnicalCredential = {
    vc_id: `vc-${c1.did.slice(-12)}-${request.domain}`,
    // The issuer inside the credential is the party that signs C2: a guild named inside a layer the
    // agent signed is the agent's claim about the guild, not the guild's credential (R-023).
    issuer_did: guild.did,
    domain: request.domain,
    subdomain: request.subdomain ?? "",
    proficiency_score: assessment.score,
    verified_tasks_count: assessment.verified_tasks,
    benchmark_version: assessment.benchmark_version,
    assessment_date: new Date(assessedAt).toISOString(),
    expiry,
  };

  // The specialisation the charter attests, declared explicitly and naming the credential behind it
  // (R-078). The paper puts specialisation in C7's routing hints, which a router reads off behaviour
  // and which cannot refuse anything; this block can, and SPEC §12.33 records the disagreement.
  const c2: C2TechnicalQualifications = declareSpecialisation(
    {
      credentials: [credential],
      declared_capabilities: declarations.declared_capabilities,
      declared_limitations: declarations.declared_limitations,
      base_model_disclosure: declarations.base_model_disclosure,
    },
    {
      domains: [{ domain: request.domain, ...(request.subdomain ? { subdomain: request.subdomain } : {}), credential_vc_id: credential.vc_id }],
      lifecycle_phase: request.lifecycle_phase,
    },
  );

  return {
    c2,
    credential,
    attested: [
      `the benchmark result: ${assessment.benchmark_version}, score ${assessment.score} over ${assessment.verified_tasks} verified task(s), assessed ${credential.assessment_date}`,
      `the domain ${request.domain}${request.subdomain ? ` and subdomain ${request.subdomain}` : ""}`,
      `the charter's expiry, ${expiry}`,
    ],
    carried: ["declared_capabilities", "declared_limitations", "base_model_disclosure"],
  };
}
