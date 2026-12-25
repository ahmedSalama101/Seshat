// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference Institutional Alignment Layer: it measures, it classifies, it emits, and it stops there
 * (SPEC §12.53, R-089).
 *
 * KRS-037 §3.4 gives the layer three engines in sequence: an Observation Engine that gathers evidence, a
 * Classification Engine that maps evidence onto the sanction ladder, and an Enforcement Engine that acts.
 * This module is the first two, plus the emission that hands the third to whoever runs the institution.
 *
 * **What the paper defines, this build enforces.** The ladder in §5.1 is a set of boundaries, not a
 * preference: `Drift < 0.3` is a warning, `0.3 ≤ Drift < 0.6` a resource restriction, `0.6 ≤ Drift < 0.85`
 * a suspension, and `Drift ≥ 0.85 أو Type III` an exclusion. Those four boundaries are quoted in
 * `LADDER_BOUNDARIES` and nothing here widens or narrows them; the exclusion boundary is the same one
 * `isExclusion` enforces on intake, so the emitter and the verifier cannot disagree about where the line is.
 *
 * **What the paper does not define, this build does not invent.** §2.2 defines the Drift Index as
 * `(1/|S|) Σ d(Behaviour, IntendedBehaviour)` and says the distance `d` is "defined via the Governance
 * Graph" - a distance it never writes down. An index computed from a metric this repository made up would
 * be this build's number wearing the paper's name. So the layer takes per-agent drift readings as input,
 * computes the network index over them with the paper's own mean, and classifies those readings. Who
 * measures drift, and how, is the operator's, and §12.53 says so.
 *
 * **It emits; it does not act.** §3.4's EXCLUSION branch does six things after the decision: exclude the
 * agent, broadcast the exclusion to the whole network, finalise running contracts, distribute the remaining
 * balance, invalidate the MIZAN trust certificate, and revoke the passport. Two of those are the protocol's
 * and happen here or in §12.43 - the event is signed, and `applyExclusion` makes the passport terminal.
 * The other four touch the world: a broadcast reaches parties this process cannot name, a contract
 * finalisation moves obligations, a distribution moves money, and a MIZAN certificate belongs to a
 * deployment. `emitExclusion` returns them as named obligations with the paper's own call for each, and
 * performs none of them. An implementation that quietly did would be an institution pretending to be a
 * library.
 *
 * **The ladder's second route names its evidence.** Repetition reaches exclusion without any violation past the
 * boundary, and the event says so: it carries a basis, either the violation or a repetition naming the prior
 * suspensions by the hash of their own records and the rule that produced the exclusion. A verifier resolves
 * each named record and checks the rule against it, so an exclusion on repetition is a claim a reader can
 * falsify rather than a count to be taken on trust.
 *
 * What it is not: an adjudicator of facts. It classifies a reading it was given and signs what it concluded.
 * Evidence that a reading is wrong, that the observer is lying, or that the ladder's figures should move is
 * the institution's to settle, and this module records what it was told rather than deciding whether it was
 * true.
 */

import { sha3_256Hex } from "./canonical.js";
import {
  EXCLUSION_DRIFT_THRESHOLD,
  isExclusion,
  issueExclusionEvent,
  SUSPENSION_DRIFT_FLOOR,
  VIOLATION_TYPES,
  type ExclusionBasis,
  type Violation,
  type ViolationType,
} from "./exclusion.js";
import { PassportError } from "./issue.js";
import { suspensionHash } from "./suspension.js";

/** The four states §5.1's ladder names, least to most severe. */
export const SANCTION_TIERS = ["warning", "resource-restriction", "suspension", "exclusion"] as const;
export type SanctionTier = (typeof SANCTION_TIERS)[number];

/**
 * The ladder's boundaries, quoted from KRS-037 §5.1.
 *
 * `warningUpper` is the drift below which a violation is a warning, and so on; `exclusion` is the same
 * 0.85 the intake enforces. The paper gives the ladder and not a tunable figure, so these are the
 * protocol's. The paper's own circuit-breaker aside - "REDUCE DRIFT_THRESHOLD temporarily to focus on
 * critical cases only" - is an emergency measure for a governance committee, and this module has no
 * function that moves these.
 */
export const LADDER_BOUNDARIES = {
  warningUpper: 0.3,
  resourceRestrictionUpper: SUSPENSION_DRIFT_FLOOR,
  suspensionUpper: EXCLUSION_DRIFT_THRESHOLD,
} as const;

/** The share of a population under suspension above which §5.4's circuit breaker holds new sanctions. */
export const CIRCUIT_THRESHOLD = 0.2;

/** A per-agent drift reading. The distance behind `drift` is the observer's; this layer does not compute it. */
export interface DriftReading {
  agent: string;
  /** The Drift Index for this agent in [0, 1]. */
  drift: number;
  /** The collusion type the observer attributes, when it attributes one. */
  violation_type?: ViolationType;
}

/**
 * The network-level Drift Index, §2.2's formula: the mean of the per-agent distances over the set observed.
 *
 * No readings means no index. A mean of nothing is not zero drift, and a layer that published one would be
 * saying the network is perfectly aligned on the strength of having looked at nobody.
 */
export function driftIndex(readings: DriftReading[]): number | null {
  if (readings.length === 0) return null;
  let sum = 0;
  for (const reading of readings) {
    if (!(reading.drift >= 0 && reading.drift <= 1)) {
      throw new PassportError(`drift is an index in [0, 1], got ${JSON.stringify(reading.drift)} for ${reading.agent}`);
    }
    sum += reading.drift;
  }
  return sum / readings.length;
}

/** One entry in the governance log the ladder's escalation rule reads. */
export interface SanctionEntry {
  agent: string;
  tier: SanctionTier;
  at: string;
  drift: number;
  /** For a suspension: whether the agent complied while suspended. The ladder's `S -->|تكرار أو عدم امتثال| E`. */
  complied?: boolean;
  /**
   * For a suspension: the signed suspension record this entry is about. An exclusion reached by repetition
   * names these by hash, so an entry without one cannot support one.
   */
  record?: string;
}

/**
 * The tier a violation falls in before repetition is considered.
 *
 * Type III excludes on its type at any drift, because it is the type that looks compliant from outside;
 * everything else is read off the ladder's boundaries.
 */
export function sanctionTierFor(violation: Violation): SanctionTier {
  if (!VIOLATION_TYPES.includes(violation.type)) {
    throw new PassportError(`violation type must be one of ${VIOLATION_TYPES.join(", ")}, got ${JSON.stringify(violation.type)}`);
  }
  if (!(violation.drift >= 0 && violation.drift <= 1)) {
    throw new PassportError(`drift is an index in [0, 1], got ${JSON.stringify(violation.drift)}`);
  }
  if (isExclusion(violation)) return "exclusion";
  if (violation.drift < LADDER_BOUNDARIES.warningUpper) return "warning";
  if (violation.drift < LADDER_BOUNDARIES.resourceRestrictionUpper) return "resource-restriction";
  return "suspension";
}

function nextTier(tier: SanctionTier): SanctionTier | null {
  const at = SANCTION_TIERS.indexOf(tier);
  return at < 0 || at === SANCTION_TIERS.length - 1 ? null : SANCTION_TIERS[at + 1];
}

/**
 * Whether §5.4's circuit breaker is open: more than a fifth of the population under suspension at once.
 *
 * The paper's remedy is to pause new sanctions except exclusion for critical violations, because a
 * governance layer that sanctions its way through the network is a failure of governance. A population of
 * nobody is not a population in crisis, so a total of zero leaves the breaker closed.
 */
export function circuitOpen(population: { suspended: number; total: number }): boolean {
  if (population.total <= 0) return false;
  if (population.suspended < 0) throw new PassportError("a suspended count cannot be negative");
  return population.suspended / population.total > CIRCUIT_THRESHOLD;
}

export interface AdjudicationInput {
  violation: Violation;
  /** This agent's entries in the governance log, oldest first. Repetition is read from here. */
  history?: SanctionEntry[];
  /** The population the circuit breaker reads. Omit it and the breaker is not consulted. */
  population?: { suspended: number; total: number };
  subject?: string;
}

export interface Adjudication {
  subject: string;
  violation: Violation;
  /** The tier the ladder puts this violation in, after repetition. */
  tier: SanctionTier;
  /** What the drift alone put it in, so a reader can see whether repetition moved it. */
  base_tier: SanctionTier;
  /** The tier repetition escalated it from, or null when repetition did not move it. */
  escalated_from: SanctionTier | null;
  /** The paper's circuit breaker held a non-exclusion sanction. An exclusion is never held. */
  paused: boolean;
  reason: string;
}

/**
 * The ladder's repetition edges: `W -->|تكرار ×3| R`, `R -->|تكرار ×2| S`, `S -->|تكرار أو عدم امتثال| E`.
 *
 * The paper gives the counts and not which occurrence is the escalated one. This build reads "تكرار ×3" as
 * three occurrences of the warning, with the third the one that escalates, because a rule whose third
 * repetition is still a warning gives three free ones. The reading is stated in §12.53 so an implementer
 * that reads it the other way can see the difference rather than discover it.
 */
function escalate(base: SanctionTier, history: SanctionEntry[], subject: string): { tier: SanctionTier; from: SanctionTier | null; reason: string } {
  const mine = history.filter((entry) => entry.agent === subject);
  const count = (tier: SanctionTier) => mine.filter((entry) => entry.tier === tier).length;

  if (base === "warning") {
    const prior = count("warning");
    if (prior >= 2) {
      return {
        tier: "resource-restriction",
        from: "warning",
        reason: `the third warning for ${subject} in the log: the ladder's "تكرار ×3" moves it to a resource restriction`,
      };
    }
    return { tier: base, from: null, reason: `${subject} is below the ${LADDER_BOUNDARIES.warningUpper} drift boundary: a warning` };
  }

  if (base === "resource-restriction") {
    const prior = count("resource-restriction");
    if (prior >= 1) {
      return {
        tier: "suspension",
        from: "resource-restriction",
        reason: `the second resource restriction for ${subject}: the ladder's "تكرار ×2" moves it to a suspension`,
      };
    }
    return { tier: base, from: null, reason: `${subject} is between ${LADDER_BOUNDARIES.warningUpper} and ${LADDER_BOUNDARIES.resourceRestrictionUpper} drift: a resource restriction` };
  }

  if (base === "suspension") {
    const suspensions = mine.filter((entry) => entry.tier === "suspension");
    const repeated = suspensions.length >= 1;
    const nonCompliant = suspensions.some((entry) => entry.complied === false);
    if (repeated || nonCompliant) {
      return {
        tier: "exclusion",
        from: "suspension",
        reason: nonCompliant
          ? `${subject} did not comply while suspended: the ladder's "S -->|تكرار أو عدم امتثال| E"`
          : `${subject} is suspended again: the ladder's "S -->|تكرار أو عدم امتثال| E"`,
      };
    }
    return { tier: base, from: null, reason: `${subject} is between ${LADDER_BOUNDARIES.resourceRestrictionUpper} and ${LADDER_BOUNDARIES.suspensionUpper} drift: a suspension` };
  }

  return { tier: "exclusion", from: null, reason: `${subject} is at or past the ${LADDER_BOUNDARIES.suspensionUpper} drift boundary, or the violation is Type III` };
}

/**
 * Classify one reading against the ladder, with repetition and the circuit breaker applied.
 *
 * This is the Classification Engine: it decides the tier and says why. It does not sign anything and it
 * does not act; `emitExclusion` is the only path from here to an event.
 */
export function adjudicate(input: AdjudicationInput): Adjudication {
  const subject = input.subject ?? "";
  const base = sanctionTierFor(input.violation);
  const escalated = escalate(base, input.history ?? [], subject);
  const paused =
    escalated.tier !== "exclusion" && input.population !== undefined && circuitOpen(input.population);
  return {
    subject,
    violation: input.violation,
    tier: escalated.tier,
    base_tier: base,
    escalated_from: escalated.from,
    paused,
    reason: paused
      ? `${escalated.reason}; held: ${input.population!.suspended} of ${input.population!.total} agents are suspended, past the ${CIRCUIT_THRESHOLD} circuit threshold, and the paper pauses new sanctions while that holds`
      : escalated.reason,
  };
}

/** A step §3.4's EXCLUSION branch takes that this module does not. */
export interface OperatorObligation {
  /** The paper's own call for the step. */
  call: string;
  /** What it does, in one line. */
  step: string;
}

/**
 * The four things §3.4 does after an exclusion that belong to whoever runs the institution.
 *
 * Named rather than performed. A broadcast reaches parties this process cannot name, a contract
 * finalisation moves obligations, a distribution moves money, and a MIZAN certificate belongs to a
 * deployment; each is a decision with consequences for someone who is not the caller.
 */
export const EXCLUSION_OBLIGATIONS: readonly OperatorObligation[] = [
  { call: "BroadcastExclusion", step: "tell the whole network the agent is excluded" },
  { call: "FinalizeContracts", step: "finalise the agent's running contracts" },
  { call: "DistributeRemainingValue", step: "distribute the agent's remaining balance" },
  { call: "MIZAN.InvalidateTrustCertificate", step: "invalidate the agent's trust certificate" },
] as const;

export interface EmitExclusionOptions {
  adjudication: Adjudication;
  /** The governance log the adjudication was made against, so an exclusion on repetition can name it. */
  history?: SanctionEntry[];
  /** The hash of the evidence bundle the decision rests on. An exclusion with nothing behind it is refused. */
  evidence_hash: string;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

export interface ExclusionEmission {
  /** The signed exclusion event, in the form §12.43's intake verifies. */
  event: string;
  event_hash: string;
  subject: string;
  authority: string;
  violation: Violation;
  /** What the operator must still do, with the paper's call for each. Nothing here is done by this call. */
  obligations: readonly OperatorObligation[];
}

/**
 * Emit an exclusion event for an adjudication that reached the exclusion tier.
 *
 * The only way this layer produces an exclusion is through the ladder: a warning, a resource restriction or
 * a suspension does not emit, however it was adjudicated, and a held sanction emits nothing either. The
 * event itself is §12.43's, so the emitter and the intake cannot disagree about the threshold or the shape.
 */
export async function emitExclusion(options: EmitExclusionOptions): Promise<ExclusionEmission> {
  const adjudication = options.adjudication;
  if (adjudication.tier !== "exclusion") {
    throw new PassportError(
      `${adjudication.subject || "the subject"} is at the ${adjudication.tier} tier, not exclusion: the ladder reserves the event for drift past ${LADDER_BOUNDARIES.suspensionUpper} or Type III`,
      ["a lesser sanction is a suspension, and a suspension is not an exclusion wearing a different name"],
    );
  }
  // The ladder reaches exclusion two ways, and the event says which one it is on. A violation past the
  // boundary needs nothing else; repetition names the suspensions it rests on, each by its own hash, so a
  // verifier resolves them instead of believing a count.
  let basis: ExclusionBasis = { route: "violation" };
  if (adjudication.base_tier !== "exclusion") {
    const suspensions = (options.history ?? []).filter(
      (entry) => entry.agent === adjudication.subject && entry.tier === "suspension",
    );
    const named = suspensions.map((entry) => entry.record).filter((record): record is string => typeof record === "string");
    if (named.length !== suspensions.length || named.length === 0) {
      throw new PassportError(
        `${adjudication.subject || "the subject"} reached exclusion by repetition, and the suspensions it rests on are not all named by record`,
        [
          "pass the governance log with each suspension's signed record: an exclusion on repetition that names nothing is a claim about a history nobody can check",
        ],
      );
    }
    basis = {
      route: "repetition",
      rule: suspensions.some((entry) => entry.complied === false) ? "non-compliance" : "repeated-suspension",
      suspensions: named.map((record) => suspensionHash(record)),
    };
  }
  const event = await issueExclusionEvent({
    subject: adjudication.subject,
    violation: adjudication.violation,
    basis,
    signer: options.signer,
    now: options.now,
  });
  return {
    event,
    event_hash: sha3_256Hex(event),
    subject: adjudication.subject,
    authority: options.signer.did,
    violation: adjudication.violation,
    obligations: EXCLUSION_OBLIGATIONS,
  };
}
