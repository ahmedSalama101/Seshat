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
    built_here: true,
    why: "a ZK-SNARK over an entropy source and a hardware binding, both built: `zk/src/registry-proof.ts` exports `provePupAbsence` and `registryPupVerifier`, `src/zk-loader.ts` loads them with no fallback so a registry refuses to start without a verifier, and `zk/test/pup-registration.test.ts` registers an agent with a real proof and refuses one whose public inputs moved. What is not measured is the 0.95: it is the paper's assumption about how often the register catches a duplicate, and the register is only as complete as the registries that feed it",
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

/**
 * An adversary, run rather than argued about (R-066, SPEC §12.61).
 *
 * The theorem's arithmetic is exact and its independence assumption is not: three mechanisms that fire for
 * the same reason on the same attempt are not three mechanisms. This simulates attempts and counts what
 * escapes, so the assumption can be seen failing instead of being asserted.
 *
 * **The model, stated rather than implied.** Each attempt draws a common cause with probability `correlation`.
 * When the common cause decides the attempt, all three detectors fire on the same draw - the adversary's
 * behaviour is the same signature for each - and the attempt escapes only if it passes the strictest one. When
 * it does not, each detector draws independently at its own `p`. `correlation` 0 is the theorem's world;
 * `correlation` 1 is an adversary whose every duplicate looks identical to all three.
 *
 * This is not a model of a real adversary, and it does not measure `p1`, `p2` or `p3`: those stay the paper's
 * figures. What it measures is how much the answer depends on an assumption the paper does not defend.
 */
export interface AdversaryOptions {
  /** How many entities attempt a second identity. */
  attempts: number;
  /** The seed, so a run is reproducible and a test can assert on it. */
  seed: number;
  /** The per-mechanism detection probabilities. Defaults to the paper's. */
  parameters?: { p1: number; p2: number; p3: number };
  /** The share of attempts whose three detectors fire on one common cause, in [0, 1]. */
  correlation?: number;
}

export interface AdversaryReport {
  attempts: number;
  detected: number;
  escaped: number;
  /** What escaped, as a share of attempts. */
  escape_rate: number;
  /** The paper's formula at the same parameters, for comparison: what independence would give. */
  formula_escape: number;
  correlation: number;
  seed: number;
  /** `escape_rate / formula_escape`, or null when the formula gives zero. How far the assumption is off. */
  times_worse: number | null;
}

/** mulberry32: small, deterministic, and good enough for counting coin flips. */
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function runAdversary(options: AdversaryOptions): AdversaryReport {
  if (!Number.isInteger(options.attempts) || options.attempts <= 0) {
    throw new PassportError(`attempts is a positive whole number, got ${JSON.stringify(options.attempts)}`);
  }
  const parameters = options.parameters ?? DETECTION_PARAMETERS;
  const correlation = options.correlation ?? 0;
  if (!(correlation >= 0 && correlation <= 1)) {
    throw new PassportError(`correlation is a share in [0, 1], got ${JSON.stringify(correlation)}`);
  }
  for (const [name, value] of Object.entries(parameters)) {
    if (!(value >= 0 && value <= 1)) {
      throw new PassportError(`${name} is a probability in [0, 1], got ${JSON.stringify(value)}`);
    }
  }
  const draws = random(options.seed);
  const strictest = Math.max(parameters.p1, parameters.p2, parameters.p3);
  let escaped = 0;
  for (let attempt = 0; attempt < options.attempts; attempt += 1) {
    const common = draws() < correlation;
    if (common) {
      // One cause, one draw: every detector sees the same signature, so the attempt passes all three or
      // none of them, and only the strictest mechanism can catch it.
      if (draws() >= strictest) escaped += 1;
      continue;
    }
    const p1 = draws() < parameters.p1;
    const p2 = draws() < parameters.p2;
    const p3 = draws() < parameters.p3;
    if (!p1 && !p2 && !p3) escaped += 1;
  }
  const escapeRate = escaped / options.attempts;
  const formulaEscape = (1 - parameters.p1) * (1 - parameters.p2) * (1 - parameters.p3);
  return {
    attempts: options.attempts,
    detected: options.attempts - escaped,
    escaped,
    escape_rate: escapeRate,
    formula_escape: formulaEscape,
    correlation,
    seed: options.seed,
    times_worse: formulaEscape === 0 ? null : escapeRate / formulaEscape,
  };
}
