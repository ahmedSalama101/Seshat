// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The three mechanisms combined: what detection probability they actually give (R-066).
 *
 * KRS-006 §5.3's Theorem 1 states that with all three enforcement mechanisms active, no entity can hold more
 * than one active identity without the network detecting the duplication with probability at least
 * `1 - ε` where `ε < 10^-6`. The paper gives the combination and its parameters:
 *
 *     P(detect) = 1 - (1 - p1)(1 - p2)(1 - p3),  with p1 = 0.95, p2 = 0.99, p3 = 0.998
 *     P(detect) >= 1 - (0.05)(0.01)(0.002) = 1 - 10^-6
 *
 * **What this module can honestly compute, and what it cannot.** The arithmetic is the paper's and it is
 * exact: three independent detection mechanisms combine that way, and with the paper's own numbers the
 * product is 1 - 10^-6 to the digit. What this repository cannot do is *measure* any of the three `p` values:
 *
 * - `p1` belongs to proof of unique possession, which is a ZK-SNARK over an entropy source (R-063 is the
 *   binding without the proof; R-045 is the proving system this repository does not have). Its 0.95 is the
 *   paper's assumption, and here it is carried as such.
 * - `p2` belongs to the resource bound: reputation cannot exceed verified tasks, which the passport can
 *   enforce but whose detection rate against a real adversary is a fact about the adversary.
 * - `p3` is the one this build has most of: the network binding of §12.50, whose statistic is computed here.
 *   The 0.998 is still the paper's figure for how often that statistic catches a duplicate, not a measured
 *   rate.
 *
 * So the row reports the combination as the paper states it, names which mechanism each `p` belongs to, and
 * says which of the three exists in this build. A number presented without that split would be a detection
 * probability for a system that is not this one.
 */

import { PassportError } from "./issue.js";

/** The paper's three parameters, in the order it names the mechanisms. */
export const DETECTION_PARAMETERS = { p1: 0.95, p2: 0.99, p3: 0.998 } as const;

/** The target the theorem promises: `1 - 10^-6`. */
export const DETECTION_TARGET = 1 - 1e-6;

/** The three mechanisms, and whether this build implements each. */
export const DETECTION_MECHANISMS = [
  {
    id: "p1",
    name: "proof of unique possession",
    built_here: false,
    why: "a ZK-SNARK over an entropy source and a hardware binding: the binding exists (SPEC §12.29), the proving system does not (R-045)",
  },
  {
    id: "p2",
    name: "reputation bounded by verified tasks",
    built_here: true,
    why: "the passport refuses a reputation above the verified task count it carries; the rate at which that catches a real adversary is a fact about the adversary",
  },
  {
    id: "p3",
    name: "network binding",
    built_here: true,
    why: "verified collaboration edges and their overlap (SPEC §12.50); the 0.998 is the paper's figure for how often the statistic catches a duplicate",
  },
] as const;

export interface DetectionResult {
  /** The probability the three mechanisms give together. */
  probability: number;
  /** `1 - probability`: what escapes all three. */
  epsilon: number;
  /** Whether the combination meets the paper's `1 - 10^-6`. */
  meets_target: boolean;
  /** The three parameters used, and where each came from. */
  parameters: { p1: number; p2: number; p3: number };
  /** Which mechanisms this build implements, by id. */
  built_here: string[];
  /** Which it does not, by id, so the number is never read as this build's own. */
  not_built_here: string[];
}

/**
 * The combination, computed.
 *
 * Each `p` is the probability that one mechanism catches a duplicate, and the theorem assumes the three are
 * independent. That assumption is the paper's; a build that wanted to defend it would need an adversary, not
 * an argument.
 */
export function detectionProbability(
  parameters: { p1: number; p2: number; p3: number } = DETECTION_PARAMETERS,
): DetectionResult {
  for (const [name, value] of Object.entries(parameters)) {
    if (!(value >= 0 && value <= 1)) {
      throw new PassportError(`${name} is a probability in [0, 1], got ${JSON.stringify(value)}`);
    }
  }
  const escapes = (1 - parameters.p1) * (1 - parameters.p2) * (1 - parameters.p3);
  const probability = 1 - escapes;
  return {
    probability,
    epsilon: escapes,
    meets_target: probability >= DETECTION_TARGET,
    parameters: { ...parameters },
    built_here: DETECTION_MECHANISMS.filter((mechanism) => mechanism.built_here).map((mechanism) => mechanism.id),
    not_built_here: DETECTION_MECHANISMS.filter((mechanism) => !mechanism.built_here).map((mechanism) => mechanism.id),
  };
}
