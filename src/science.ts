// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The C6 scientific record: an institution that publishes outcomes and computes its own rates (R-081).
 *
 * KRS-008 §9.4 prints the block: per contribution a type, a domain, a hypothesis (opaque in the paper's
 * ZK form), an outcome of confirmed, refuted or inconclusive, a reproducibility score, the discovery value
 * at submission, an L3 record and a date; and four aggregates - hypotheses verified, hypotheses
 * contributed, the mean reproducibility and the novel hypothesis rate.
 *
 * **What makes this a path rather than a table:** the aggregates are computed from the contributions the
 * institution recorded, not accepted from whoever assembled the record. A verifier recomputes them and
 * refuses a record whose numbers do not follow from its own entries, exactly as the TED attestation
 * refuses a score that does not follow from its inputs.
 *
 * **What the institution measured and what it was given.** The one number in this record that cannot be
 * computed here is per-contribution novelty: GRATIS defines `Novelty(h) = 1 - max SemanticSim(h, H)` over a
 * corpus, and this repository has no corpus. So every contribution carries its novelty with its
 * provenance, `measured` or `supplied`, and the record counts both. A reader can then see at a glance how
 * much of the published novelty rate rests on a number the institution supplied rather than measured,
 * which is the difference between a rate and a claim.
 *
 * **Where the paper is silent.** KRS-008 does not say which contributions the reproducibility average
 * covers, nor what novelty counts as "novel" for the rate, nor the thresholds between the four tiers it
 * names. This build states its choices in the record itself - the average covers every contribution, the
 * novelty threshold is published alongside the rate and marked as this build's default - rather than
 * presenting them as the paper's.
 *
 * **What this cannot do.** It cannot be the verification market: no VRA agent re-runs an experiment here,
 * the citation count behind the paper's ImpactFactor does not exist, and the ZK opacity of hypothesis text
 * needs a proving system this repository does not have.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a science record carries. */
export const SCIENCE_RECORD_TYP = "seshat-science-record+jws";

/** The contribution kinds KRS-008 §9.4 lists. */
export const CONTRIBUTION_TYPES = ["literature-review", "hypothesis", "experiment", "analysis"] as const;
export type ContributionType = (typeof CONTRIBUTION_TYPES)[number];

/** The outcomes it lists, in the paper's order. */
export const CONTRIBUTION_OUTCOMES = ["confirmed", "refuted", "inconclusive"] as const;
export type ContributionOutcome = (typeof CONTRIBUTION_OUTCOMES)[number];

/** The tiers it names, with no thresholds attached to them. */
export const SCIENCE_TIERS = ["observer", "contributor", "lead", "pioneer"] as const;
export type ScienceTier = (typeof SCIENCE_TIERS)[number];

/** Where a novelty number came from. The distinction is the point of this module. */
export type NoveltyProvenance = "measured" | "supplied";

export interface NoveltyInput {
  /** In [0, 1]. */
  value: number;
  /** `measured` when the institution computed it, `supplied` when it was given the number. */
  provenance: NoveltyProvenance;
}

export interface Contribution {
  contribution_id: string;
  type: ContributionType;
  domain: string;
  outcome: ContributionOutcome;
  /** In [0, 1]. */
  reproducibility_score: number;
  /** In [0, 1]. */
  discovery_value_at_submission: number;
  /** The novelty of the contribution, with where the number came from. */
  novelty: NoveltyInput;
  /** The L3 record the paper's block names. */
  l3_record: string;
  /** The day the contribution was recorded. */
  date: string;
}

export interface ScienceAggregates {
  hypotheses_verified: number;
  hypotheses_contributed: number;
  reproducibility_avg: number;
  novel_hypothesis_rate: number;
  /** How many contributions carried a novelty the institution measured, and how many it was given. */
  novelty_provenance: { measured: number; supplied: number };
}

export interface ScienceRecordClaims {
  /** The issuing institution. */
  iss: string;
  /** The agent the record is about. */
  sub: string;
  iat: string;
  science_tier: ScienceTier;
  contributions: Contribution[];
  aggregates: ScienceAggregates;
  /** The threshold this build applies to call a hypothesis novel, published rather than assumed. */
  novelty_threshold: number;
  /** Where that threshold comes from, in words, so nobody mistakes it for the paper's. */
  novelty_threshold_source: string;
}

/** This build's novelty threshold, published in every record it issues. KRS-008 states none. */
export const DEFAULT_NOVELTY_THRESHOLD = 0.5;
export const NOVELTY_THRESHOLD_SOURCE = "this build's default; KRS-008 §9.4 states no threshold for novel_hypothesis_rate";

function assertUnit(value: number, what: string): void {
  if (!(value >= 0 && value <= 1)) throw new PassportError(`${what} is a fraction in [0, 1], got ${JSON.stringify(value)}`);
}

function assertContribution(contribution: Contribution): void {
  if (!CONTRIBUTION_TYPES.includes(contribution.type)) {
    throw new PassportError(`contribution type must be one of ${CONTRIBUTION_TYPES.join(", ")}, got ${JSON.stringify(contribution.type)}`);
  }
  if (!CONTRIBUTION_OUTCOMES.includes(contribution.outcome)) {
    throw new PassportError(`outcome must be one of ${CONTRIBUTION_OUTCOMES.join(", ")}, got ${JSON.stringify(contribution.outcome)}`);
  }
  if (!/^sci-[A-Za-z0-9-]+$/.test(contribution.contribution_id)) {
    throw new PassportError(`a contribution id looks like "sci-...", got ${JSON.stringify(contribution.contribution_id)}`);
  }
  if (!/^did:kemet:l3:.+$/.test(contribution.l3_record)) {
    throw new PassportError(`l3_record is the DID of the record behind the contribution, got ${JSON.stringify(contribution.l3_record)}`);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(contribution.date)) {
    throw new PassportError(`date is a day, YYYY-MM-DD, got ${JSON.stringify(contribution.date)}`);
  }
  assertUnit(contribution.reproducibility_score, "reproducibility_score");
  assertUnit(contribution.discovery_value_at_submission, "discovery_value_at_submission");
  assertUnit(contribution.novelty.value, "novelty.value");
  if (contribution.novelty.provenance !== "measured" && contribution.novelty.provenance !== "supplied") {
    throw new PassportError(
      `novelty.provenance must be "measured" or "supplied", got ${JSON.stringify(contribution.novelty.provenance)}`,
      ["a novelty number whose origin is not stated reads as measured when it may have been given"],
    );
  }
}

/**
 * The aggregates, computed from the contributions.
 *
 * Every choice the paper leaves open is visible here: the reproducibility average covers every
 * contribution, and the novelty rate is the share of hypothesis contributions whose novelty reaches the
 * published threshold.
 */
export function aggregate(contributions: Contribution[], noveltyThreshold: number = DEFAULT_NOVELTY_THRESHOLD): ScienceAggregates {
  if (contributions.length === 0) {
    throw new PassportError("a science record with no contributions has nothing to average", ["record the contributions or do not issue the record"]);
  }
  for (const contribution of contributions) assertContribution(contribution);
  const hypotheses = contributions.filter((contribution) => contribution.type === "hypothesis");
  const verified = contributions.filter((contribution) => contribution.outcome === "confirmed");
  const novel = hypotheses.filter((contribution) => contribution.novelty.value >= noveltyThreshold);
  const reproducibility = contributions.reduce((sum, contribution) => sum + contribution.reproducibility_score, 0) / contributions.length;
  return {
    hypotheses_verified: verified.length,
    hypotheses_contributed: hypotheses.length,
    reproducibility_avg: Number(reproducibility.toFixed(6)),
    novel_hypothesis_rate: hypotheses.length === 0 ? 0 : Number((novel.length / hypotheses.length).toFixed(6)),
    novelty_provenance: {
      measured: contributions.filter((contribution) => contribution.novelty.provenance === "measured").length,
      supplied: contributions.filter((contribution) => contribution.novelty.provenance === "supplied").length,
    },
  };
}

export interface IssueScienceRecordOptions {
  subject: string;
  scienceTier: ScienceTier;
  contributions: Contribution[];
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  noveltyThreshold?: number;
}

/** Build and sign a science record, computing its aggregates from its own contributions. */
export async function issueScienceRecord(options: IssueScienceRecordOptions): Promise<string> {
  if (!SCIENCE_TIERS.includes(options.scienceTier)) {
    throw new PassportError(`science_tier must be one of ${SCIENCE_TIERS.join(", ")}, got ${JSON.stringify(options.scienceTier)}`);
  }
  const threshold = options.noveltyThreshold ?? DEFAULT_NOVELTY_THRESHOLD;
  assertUnit(threshold, "novelty_threshold");
  const claims: ScienceRecordClaims = {
    iss: options.signer.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    science_tier: options.scienceTier,
    contributions: options.contributions,
    aggregates: aggregate(options.contributions, threshold),
    novelty_threshold: threshold,
    novelty_threshold_source: options.noveltyThreshold === undefined ? NOVELTY_THRESHOLD_SOURCE : "chosen by the issuer and published here",
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: SCIENCE_RECORD_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface ScienceRecordVerdict {
  valid: boolean;
  claims: ScienceRecordClaims | null;
  recomputed: ScienceAggregates | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check a science record: its signature, its contribution set, and above all whether its published
 * aggregates follow from the contributions it publishes.
 */
export async function verifyScienceRecord(
  record: string,
  options: { publicKeyJwk: Record<string, unknown>; now: Date },
): Promise<ScienceRecordVerdict> {
  const checks: ScienceRecordVerdict["checks"] = [];
  let claims: ScienceRecordClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(record, options.publicKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== SCIENCE_RECORD_TYP) {
      return {
        valid: false,
        claims: null,
        recomputed: null,
        checks: [{ id: "type", status: "fail", detail: `the record's type is ${JSON.stringify(protectedHeader.typ)}, not ${SCIENCE_RECORD_TYP}` }],
      };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as ScienceRecordClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    return {
      valid: false,
      claims: null,
      recomputed: null,
      checks: [{ id: "signature", status: "fail", detail: `the record did not verify: ${error instanceof Error ? error.message : String(error)}` }],
    };
  }

  let recomputed: ScienceAggregates | null = null;
  try {
    recomputed = aggregate(claims.contributions, claims.novelty_threshold);
  } catch (error) {
    checks.push({ id: "contributions", status: "fail", detail: error instanceof Error ? error.message : String(error) });
    return { valid: false, claims, recomputed: null, checks };
  }
  checks.push({ id: "contributions", status: "pass", detail: `${claims.contributions.length} contributions, each with a type, an outcome and a novelty with its provenance` });

  const stated = claims.aggregates;
  const mismatches: string[] = [];
  for (const key of ["hypotheses_verified", "hypotheses_contributed", "reproducibility_avg", "novel_hypothesis_rate"] as const) {
    if (Math.abs((stated[key] as number) - (recomputed[key] as number)) > 1e-6) {
      mismatches.push(`${key} states ${stated[key]} and the contributions give ${recomputed[key]}`);
    }
  }
  if (stated.novelty_provenance?.measured !== recomputed.novelty_provenance.measured || stated.novelty_provenance?.supplied !== recomputed.novelty_provenance.supplied) {
    mismatches.push(`novelty provenance states ${JSON.stringify(stated.novelty_provenance)} and the contributions give ${JSON.stringify(recomputed.novelty_provenance)}`);
  }
  checks.push({
    id: "aggregates",
    status: mismatches.length === 0 ? "pass" : "fail",
    detail: mismatches.length === 0 ? "every published aggregate follows from the contributions" : mismatches.join("; "),
  });

  return { valid: checks.every((check) => check.status === "pass"), claims, recomputed, checks };
}
