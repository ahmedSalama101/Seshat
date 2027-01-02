// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A reputation score a verifier can recompute (SPEC §12.9).
 *
 * The papers' C4 carries a MIZAN score produced by an oracle that recomputes the platform
 * distribution every day and publishes signed quarterly snapshots (KRS-006 §8.1, §9.2). That number
 * is not recomputable by anyone who does not have the distribution: a verifier holding a passport can
 * read it and cannot check it. This module is the other kind of number - one computed from the signed
 * objects a passport already carries, by a formula that is published, so a verifier recomputes it and
 * gets the same answer or refuses the claim.
 *
 * What it is not: a judgement about an agent's quality. It is a summary of what was attested, by whom,
 * and how long ago, and every input stays visible so a reader can disagree with the weighting rather
 * than with an opaque number.
 *
 * The rules, and each exists because the alternative was measured wrong somewhere else in this
 * repository:
 *
 *   - **Self-written values never move it.** An input whose issuer is its own subject counts zero,
 *     whatever it says.
 *   - **Circular sets count zero.** If A attested about B and B attested about A, neither gains, which
 *     is the same rule the work record applies to completion attestations (SPEC §12.4).
 *   - **Weight by who spoke.** A self-asserted issuer counts zero, a peer counts one, a role-attested
 *     party counts two: the same ordering the passport's own trust levels use, so a number here cannot
 *     be bought by a party the verifier would not otherwise listen to.
 *   - **Decay by age.** An input's weight halves every half-life, so an old record fades rather than
 *     standing for ever.
 *   - **Every number is exact.** Weights and the sum are scaled integers, never floats, so two
 *     verifiers on two machines get the same digits.
 */

import type { TrustLevel } from "./types.js";

/** The formula's name and version, carried with every score so a reader knows what they recomputed. */
export const REPUTATION_FORMULA = "seshat-reputation-v1";

/** What an input can be. Each kind weighs what it is worth as evidence, not what it says. */
export type ReputationInputKind = "attestation" | "verdict" | "vouch";

/** One signed fact, as a verifier read it. Nothing here is trusted: it is what the caller verified. */
export interface ReputationInput {
  /** The object's own id, so the same fact presented twice counts once. */
  id: string;
  kind: ReputationInputKind;
  /** The DID the fact is about. */
  subject_did: string;
  /** The DID that signed it. */
  issuer_did: string;
  /** The trust this verifier assigns the issuer's own credential. Self-asserted counts zero. */
  issuer_trust: TrustLevel;
  /** When the fact happened, not when it was read. */
  at: string;
  /** For an attestation: what the client said the outcome was. */
  outcome?: "completed" | "partial" | "failed";
  /** For an attestation: the quality the client claimed, 0 to 1, as a decimal string. */
  quality?: string;
}

export interface ReputationScore {
  formula: string;
  subject_did: string;
  /** 0 to 100 with two decimals. A summary of attested facts, not a judgement. */
  score: string;
  /** How many inputs counted, and what they weighed, so the number can be checked line by line. */
  counted: number;
  /** Inputs that counted for nothing, each with the reason. Nothing is dropped silently. */
  ignored: { id: string; why: string }[];
  /** The exact weight the counted inputs add up to, scaled by 10^6. */
  weight: string;
  as_of: string;
}

export interface ReputationOptions {
  /** The DID the score is about. Inputs about anyone else are ignored. */
  subject: string;
  /** When the score is read. Decay is measured from here, so a score is always "as of" a moment. */
  now: Date;
  /** Days for an input's weight to halve. Default 365. */
  halfLifeDays?: number;
  /** The weight at which the score reaches 50. Default 8. */
  halfWeight?: string;
}

/** Trust weights: a party's own word is worth nothing, a peer's one, a role-attested party's two. */
const TRUST_WEIGHT: Record<TrustLevel, number> = {
  "self-asserted": 0,
  "peer-attested": 1,
  // A role its signer claims for itself is worth what any peer's word is worth: nobody else said it.
  "self-claimed-role": 1,
  "role-attested": 2,
};

/** Kind weights in thousandths: a completion attestation is the strongest fact here. */
const KIND_WEIGHT: Record<ReputationInputKind, number> = {
  attestation: 1000,
  verdict: 500,
  vouch: 250,
};

/** Outcome weights in thousandths, applied to an attestation only. */
const OUTCOME_WEIGHT: Record<"completed" | "partial" | "failed", number> = {
  completed: 1000,
  partial: 500,
  failed: 0,
};

/**
 * The scale the score arithmetic works in: a millionth. Exported because the action log (§12.11)
 * computes its score the same way, and two copies of this constant would drift.
 */
export const REPUTATION_SCALE = 1_000_000n;
const SCALE = REPUTATION_SCALE;
const DECIMAL = /^\d+(?:\.\d{1,6})?$/;

/** A decimal string as a scaled integer, or null when it is not one. */
export function scaled(value: string): bigint | null {
  if (!DECIMAL.test(value)) return null;
  const [whole = "0", fraction = ""] = value.split(".");
  return BigInt(`${whole}${fraction}`) * 10n ** BigInt(6 - fraction.length);
}

/** Integer square root, by Newton's method, for the scaled square roots decay needs. */
function isqrt(value: bigint): bigint {
  if (value < 2n) return value;
  let x = value;
  let y = (x + 1n) / 2n;
  while (y < x) {
    x = y;
    y = (x + value / x) / 2n;
  }
  return x;
}

/**
 * The decay factor for an age in milliseconds, as a scaled integer.
 *
 * `2^(-age/halfLife)`: whole half-lives by halving, then the remaining fraction by its binary
 * expansion, each bit a repeated square root of one half. Integer arithmetic throughout, so two
 * verifiers on two machines get the same digits. An input dated after `now` never reaches here - the
 * caller refuses it, because a fact that has not happened yet is not evidence.
 */
export function decayFactor(ageMs: number, halfLifeMs: number): bigint {
  if (ageMs <= 0) return SCALE;
  let factor = SCALE;
  let remaining = ageMs;
  while (remaining >= halfLifeMs) {
    factor /= 2n;
    remaining -= halfLifeMs;
    if (factor === 0n) return 0n;
  }
  if (remaining === 0) return factor;
  // The fraction of a half-life left, scaled, and then read bit by bit: 2^-f = product of 2^-(bit/2^i).
  let fraction = (BigInt(Math.round((remaining / halfLifeMs) * 1_000_000)) * SCALE) / 1_000_000n;
  // The first bit is half of a half-life, which is 2^(-1/2) and not 2^(-1): starting at one half
  // made every fractional age decay one power too fast, so a record lost more than the formula says.
  let root = isqrt((SCALE * SCALE) / 2n);
  const half = SCALE / 2n;
  for (let step = 0; step < 20 && fraction > 0n; step += 1) {
    if (fraction >= half) {
      factor = (factor * root) / SCALE;
      fraction -= half;
    }
    fraction *= 2n;
    root = isqrt(root * SCALE);
  }
  return factor;
}

/** Whether two DIDs attested about each other, which makes both worthless by the circularity rule. */
function circularPairs(inputs: readonly ReputationInput[]): Set<string> {
  const edges = new Set<string>();
  for (const input of inputs) {
    if (input.issuer_did === input.subject_did) continue;
    edges.add(`${input.issuer_did}\u0000${input.subject_did}`);
  }
  const circular = new Set<string>();
  for (const edge of edges) {
    const [from, to] = edge.split("\u0000") as [string, string];
    if (edges.has(`${to}\u0000${from}`)) {
      circular.add(from);
      circular.add(to);
    }
  }
  return circular;
}

/**
 * Compute the score for one subject from the inputs a verifier has already checked.
 *
 * Nothing here verifies a signature: an input that did not verify must not be handed in. What this
 * function decides is what the verified facts are worth, and it says so line by line.
 */
export function reputationScore(inputs: readonly ReputationInput[], options: ReputationOptions): ReputationScore {
  const halfLifeDays = options.halfLifeDays ?? 365;
  if (!Number.isFinite(halfLifeDays) || halfLifeDays <= 0) {
    throw new Error("halfLifeDays must be a positive number of days");
  }
  const halfLifeMs = halfLifeDays * 86_400_000;
  const halfWeight = scaled(options.halfWeight ?? "8");
  if (halfWeight === null || halfWeight <= 0n) throw new Error('halfWeight must be a positive decimal string such as "8"');

  const nowMs = options.now.getTime();
  const ignored: { id: string; why: string }[] = [];
  const seen = new Set<string>();
  const about = inputs.filter((input) => input.subject_did === options.subject);
  const circular = circularPairs(inputs);

  let weight = 0n;
  let counted = 0;
  for (const input of about) {
    const where = input.id || "(no id)";
    if (seen.has(input.id)) {
      ignored.push({ id: where, why: "presented more than once, counted once" });
      continue;
    }
    seen.add(input.id);
    if (input.issuer_did === input.subject_did) {
      ignored.push({ id: where, why: "the subject's own word about itself counts for nothing" });
      continue;
    }
    if (circular.has(input.issuer_did)) {
      ignored.push({ id: where, why: "circular: this issuer and this subject attested about each other, so neither gains" });
      continue;
    }
    const trust = TRUST_WEIGHT[input.issuer_trust] ?? 0;
    if (trust === 0) {
      ignored.push({ id: where, why: `an issuer whose credential is ${input.issuer_trust} is worth nothing here` });
      continue;
    }
    const at = Date.parse(input.at);
    if (!Number.isFinite(at)) {
      ignored.push({ id: where, why: `at ${JSON.stringify(input.at)} is not a timestamp` });
      continue;
    }
    if (at > nowMs) {
      ignored.push({ id: where, why: "dated after the moment the score is read, so it cannot have happened yet" });
      continue;
    }
    let quality = SCALE;
    if (input.quality !== undefined) {
      const parsed = scaled(input.quality);
      if (parsed === null || parsed > SCALE) {
        ignored.push({ id: where, why: `quality ${JSON.stringify(input.quality)} is not a number between 0 and 1` });
        continue;
      }
      quality = parsed;
    }
    const outcome = input.kind === "attestation" ? OUTCOME_WEIGHT[input.outcome ?? "completed"] : 1000;
    if (outcome === 0) {
      ignored.push({ id: where, why: `the outcome was ${input.outcome}, which is evidence against, not for` });
      continue;
    }
    // weight = trust x kind x outcome x quality x decay, in units of 10^-6. Kind and outcome are
    // thousandths, quality and decay are millionths, so the divisor is 1000 x 1000 x 10^6.
    const numerator =
      BigInt(trust) * BigInt(KIND_WEIGHT[input.kind]) * BigInt(outcome) * quality * decayFactor(nowMs - at, halfLifeMs);
    const contribution = numerator / (1000n * 1000n * SCALE);
    if (contribution === 0n) {
      ignored.push({ id: where, why: "old enough, or light enough, that it rounds to nothing" });
      continue;
    }
    weight += contribution;
    counted += 1;
  }

  // score = 100 * weight / (weight + halfWeight), which is 50 at halfWeight, never reaches 100, and
  // rises with every fact that counts. Exact integers, then two decimal places, rounded half-up once.
  const numerator = 100n * weight * SCALE;
  const denominator = weight + halfWeight;
  const scoreScaled = (numerator + denominator / 2n) / denominator;
  const whole = scoreScaled / SCALE;
  const fraction = (scoreScaled % SCALE) / 10_000n;
  return {
    formula: REPUTATION_FORMULA,
    subject_did: options.subject,
    score: `${whole}.${fraction.toString().padStart(2, "0")}`,
    counted,
    ignored,
    weight: weight.toString(),
    as_of: options.now.toISOString(),
  };
}
