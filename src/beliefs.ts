// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * MIZAN's belief store: what an observer believes about an agent's type, kept so a migration can carry it
 * (R-062, SPEC §12.55).
 *
 * KRS-002 §4.2 defines the belief as a Gaussian over a seven-dimensional type space in [0,1]^7, one per
 * (observer, subject) pair: `μ_i(θ_j) = N(θ̂_j, Σ_j)`, seeded from what is public about the agent and
 * updated after every interaction by Bayes' rule. The paper makes the update computable by keeping the
 * belief Gaussian and giving it as a Kalman step, with an observation matrix H and observation noise R.
 *
 * **The likelihood is the observer's.** H, R and the observed values come in from whoever did the observing.
 * A store that invented an observation to keep the update machinery turning would be manufacturing the thing
 * it is supposed to record, so an update with no likelihood is refused rather than read as a prior.
 *
 * **A contradiction is kept, not resolved.** KRS-002 has no contradiction rule for beliefs; its only mention
 * of conflict is a theorem about guild and agent objectives in the pricing model. So the rule here is this
 * build's and §12.55 says so: an observation whose innovation is more than `CONTRADICTION_SIGMAS` standard
 * deviations from what the standing belief predicted is a different belief, not a correction of it, and the
 * store keeps both and answers with the conflict. A store that quietly chose the newer one would hide the
 * disagreement that its holder most needs to see.
 *
 * **Decay is the paper's exponential applied to confidence.** §4.4 gives `Exp(d,t) = Exp(d,t₀)·e^{-λ_d(t-t₀)}`
 * with a λ per domain, for pricing expertise. It does not say what happens to a belief nobody has refreshed.
 * This build applies the same exponential to the covariance: a belief decays back toward the uncertainty of
 * its prior, so an agent unobserved for a year is believed less precisely than one observed yesterday. That
 * is this build's rule on the paper's formula, marked as such rather than presented as the paper's.
 *
 * **What a migration converts, it counts.** `convertBeliefs` carries every belief it can place and names
 * every one it cannot - an observer the destination does not name, a subject it cannot resolve - with the
 * reason. "Converted" in an admission record means a number, the subjects behind it, and what was dropped.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, hashOf } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The type space KRS-002 gives an agent: seven dimensions, each in [0, 1]. */
export const TYPE_DIMENSIONS = 7;

/** The JWS type a belief bundle carries. */
export const BELIEF_BUNDLE_TYP = "seshat-belief-bundle+jws";

/**
 * §4.4's decay rates per domain, per year, as the paper's table gives them.
 *
 * Software 0.693 (12-month half-life), security 0.924 (9 months), AI and machine learning 0.578 (14 months),
 * law and regulation 0.231 (3 years), clinical medicine 0.139 (5 years), civil engineering 0.070 (10 years),
 * general knowledge and method 0.035 (20 years).
 */
export const DOMAIN_DECAY = {
  "software-engineering": 0.693,
  "information-security": 0.924,
  "ai-ml": 0.578,
  "law-regulation": 0.231,
  "clinical-medicine": 0.139,
  "civil-engineering": 0.07,
  "general": 0.035,
} as const;
export type BeliefDomain = keyof typeof DOMAIN_DECAY;

/**
 * How far an observation has to land from what the belief predicted, in standard deviations of its own
 * noise, before the store treats it as a second belief rather than a correction. This build's number: the
 * paper gives no contradiction rule to take one from.
 */
export const CONTRADICTION_SIGMAS = 3;

/** An observation an observer made, in the form the Kalman step needs. */
export interface BeliefObservation {
  /** H, the m×7 matrix relating the type to what was measured. */
  h: number[][];
  /** R, the m×m observation noise. */
  r: number[][];
  /** The observed values, m of them. */
  observed: number[];
  at: string;
}

/** One observer's belief about one subject. */
export interface Belief {
  observer: string;
  subject: string;
  /** The posterior mean θ̂, seven values in [0, 1]. */
  mean: number[];
  /** The posterior covariance Σ, 7×7. */
  covariance: number[][];
  /** When this belief was last written. */
  at: string;
  /** How many observations it rests on. Zero means it is still the prior. */
  observations: number;
  /** The observation it was last updated from. Absent exactly when `observations` is zero. */
  last_observation?: BeliefObservation;
}

type Matrix = number[][];

function dims(matrix: Matrix, rows: number, columns: number, what: string): void {
  if (!Array.isArray(matrix) || matrix.length !== rows) {
    throw new PassportError(`${what} must be ${rows} rows, got ${Array.isArray(matrix) ? matrix.length : typeof matrix}`);
  }
  for (const row of matrix) {
    if (!Array.isArray(row) || row.length !== columns) {
      throw new PassportError(`${what} must be ${rows}×${columns}, got a row of ${Array.isArray(row) ? row.length : typeof row}`);
    }
    for (const value of row) {
      if (typeof value !== "number" || !Number.isFinite(value)) {
        throw new PassportError(`${what} carries a value that is not a finite number: ${JSON.stringify(value)}`);
      }
    }
  }
}

function multiply(a: Matrix, b: Matrix): Matrix {
  const out: Matrix = a.map(() => new Array(b[0].length).fill(0));
  for (let i = 0; i < a.length; i += 1) {
    for (let k = 0; k < b.length; k += 1) {
      const factor = a[i][k];
      if (factor === 0) continue;
      for (let j = 0; j < b[0].length; j += 1) out[i][j] += factor * b[k][j];
    }
  }
  return out;
}

function transpose(a: Matrix): Matrix {
  return a[0].map((_value, column) => a.map((row) => row[column]));
}

function subtract(a: Matrix, b: Matrix): Matrix {
  return a.map((row, i) => row.map((value, j) => value - b[i][j]));
}

function add(a: Matrix, b: Matrix): Matrix {
  return a.map((row, i) => row.map((value, j) => value + b[i][j]));
}

function identity(n: number): Matrix {
  return Array.from({ length: n }, (_unused, i) => Array.from({ length: n }, (_v, j) => (i === j ? 1 : 0)));
}

/** Gauss-Jordan with partial pivoting. A singular matrix is refused rather than silently inverted. */
function inverse(a: Matrix): Matrix {
  const n = a.length;
  const work = a.map((row, i) => [...row, ...identity(n)[i]]);
  for (let column = 0; column < n; column += 1) {
    let pivot = column;
    for (let row = column + 1; row < n; row += 1) {
      if (Math.abs(work[row][column]) > Math.abs(work[pivot][column])) pivot = row;
    }
    if (Math.abs(work[pivot][column]) < 1e-12) {
      throw new PassportError("the observation noise is singular: this observation says nothing about the type", [
        "an observation whose noise has no inverse cannot be inverted into a belief",
      ]);
    }
    [work[column], work[pivot]] = [work[pivot], work[column]];
    const divisor = work[column][column];
    for (let j = 0; j < 2 * n; j += 1) work[column][j] /= divisor;
    for (let row = 0; row < n; row += 1) {
      if (row === column) continue;
      const factor = work[row][column];
      if (factor === 0) continue;
      for (let j = 0; j < 2 * n; j += 1) work[row][j] -= factor * work[column][j];
    }
  }
  return work.map((row) => row.slice(n));
}

function clip(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function assertBeliefShape(belief: Belief, what: string): void {
  if (typeof belief.observer !== "string" || belief.observer === "") throw new PassportError(`${what} has no observer`);
  if (typeof belief.subject !== "string" || belief.subject === "") throw new PassportError(`${what} has no subject`);
  if (!Array.isArray(belief.mean) || belief.mean.length !== TYPE_DIMENSIONS) {
    throw new PassportError(`${what}: a type is ${TYPE_DIMENSIONS} dimensions, got ${Array.isArray(belief.mean) ? belief.mean.length : typeof belief.mean}`);
  }
  for (const value of belief.mean) {
    if (!(value >= 0 && value <= 1)) throw new PassportError(`${what}: a type dimension is in [0, 1], got ${JSON.stringify(value)}`);
  }
  dims(belief.covariance, TYPE_DIMENSIONS, TYPE_DIMENSIONS, `${what}: covariance`);
  if (belief.observations < 0 || !Number.isInteger(belief.observations)) {
    throw new PassportError(`${what}: observations is a count, got ${JSON.stringify(belief.observations)}`);
  }
  if (belief.observations === 0 && belief.last_observation !== undefined) {
    throw new PassportError(`${what} carries an observation and says it rests on none`);
  }
  if (belief.observations > 0 && belief.last_observation === undefined) {
    throw new PassportError(`${what} says it was updated and carries no observation: that is a prior wearing an update's clothes`, [
      "an update without its likelihood cannot be checked, and a store that accepted one would be recording a belief it cannot account for",
    ]);
  }
}

/** The prior the paper seeds a belief with: the public mean and the initial spread, both supplied. */
export function priorFrom(profile: { mean: number[]; covariance: number[][] }): Belief {
  const belief: Belief = {
    observer: "",
    subject: "",
    mean: profile.mean,
    covariance: profile.covariance,
    at: new Date(0).toISOString(),
    observations: 0,
  };
  if (!Array.isArray(profile.mean) || profile.mean.length !== TYPE_DIMENSIONS) {
    throw new PassportError(`a prior is ${TYPE_DIMENSIONS} dimensions, got ${Array.isArray(profile.mean) ? profile.mean.length : typeof profile.mean}`);
  }
  for (const value of profile.mean) {
    if (!(value >= 0 && value <= 1)) throw new PassportError(`a prior dimension is in [0, 1], got ${JSON.stringify(value)}`);
  }
  dims(profile.covariance, TYPE_DIMENSIONS, TYPE_DIMENSIONS, "a prior's covariance");
  return belief;
}

function prediction(belief: Belief, observation: BeliefObservation): { predicted: number[]; innovationCovariance: Matrix } {
  dims(observation.h, observation.h.length, TYPE_DIMENSIONS, "H");
  dims(observation.r, observation.h.length, observation.h.length, "R");
  if (!Array.isArray(observation.observed) || observation.observed.length !== observation.h.length) {
    throw new PassportError(`the observation measured ${observation.h.length} values and carries ${Array.isArray(observation.observed) ? observation.observed.length : typeof observation.observed}`);
  }
  const hSigma = multiply(observation.h, belief.covariance);
  const innovationCovariance = add(multiply(hSigma, transpose(observation.h)), observation.r);
  const predicted = multiply(observation.h, belief.mean.map((value) => [value])).map((row) => row[0]);
  return { predicted, innovationCovariance };
}

/**
 * The Kalman step §4.2 gives: `K = Σ Hᵀ (H Σ Hᵀ + R)^{-1}`, `θ̂' = θ̂ + K(a − Hθ̂)`,
 * `Σ' = (I − K H) Σ`, with the mean clipped back into the type space the paper defines it on.
 */
export function updateBelief(belief: Belief, observation: BeliefObservation): Belief {
  assertBeliefShape(belief, "the belief being updated");
  if (
    observation === undefined ||
    observation === null ||
    !Array.isArray(observation.h) ||
    observation.h.length === 0 ||
    !Array.isArray(observation.r) ||
    !Array.isArray(observation.observed) ||
    observation.observed.length === 0
  ) {
    throw new PassportError("an update needs a likelihood - H, R and the values observed - and this carries none", [
      "the store records what an observer measured; it does not manufacture a measurement to keep the update turning",
    ]);
  }
  const { predicted, innovationCovariance } = prediction(belief, observation);
  const gain = multiply(multiply(belief.covariance, transpose(observation.h)), inverse(innovationCovariance));
  const residual = observation.observed.map((value, index) => value - predicted[index]);
  const moved = belief.mean.map((value, index) => value + gain[index].reduce((sum, factor, k) => sum + factor * residual[k], 0));
  const nextCovariance = multiply(subtract(identity(TYPE_DIMENSIONS), multiply(gain, observation.h)), belief.covariance);
  return {
    observer: belief.observer,
    subject: belief.subject,
    mean: moved.map(clip),
    covariance: nextCovariance.map((row, i) => row.map((value, j) => (nextCovariance[j][i] + value) / 2)),
    at: observation.at,
    observations: belief.observations + 1,
    last_observation: observation,
  };
}

/**
 * How far an observation landed from what the belief predicted, in standard deviations of the innovation.
 *
 * The largest standardised residual across the observed dimensions. It is what tells a correction from a
 * contradiction, and it needs nothing the observer did not supply.
 */
export function innovationSigmas(belief: Belief, observation: BeliefObservation): number {
  const { predicted, innovationCovariance } = prediction(belief, observation);
  let worst = 0;
  observation.observed.forEach((value, index) => {
    const variance = innovationCovariance[index][index];
    if (variance <= 0) throw new PassportError("an observation's noise leaves no variance: the residual has no scale");
    worst = Math.max(worst, Math.abs(value - predicted[index]) / Math.sqrt(variance));
  });
  return worst;
}

/** §4.4's exponential, applied to the belief's covariance: it decays back toward the prior's uncertainty. */
export function decayBelief(
  belief: Belief,
  options: { at: Date; domain: BeliefDomain; priorCovariance: number[][] },
): Belief {
  dims(options.priorCovariance, TYPE_DIMENSIONS, TYPE_DIMENSIONS, "the prior covariance");
  const elapsedYears = (options.at.getTime() - Date.parse(belief.at)) / (365 * 24 * 60 * 60 * 1000);
  if (elapsedYears <= 0) return belief;
  const rate = DOMAIN_DECAY[options.domain];
  if (rate === undefined) throw new PassportError(`no decay rate for ${JSON.stringify(options.domain)}: the paper gives one per domain`);
  const retained = Math.exp(-rate * elapsedYears);
  return {
    ...belief,
    covariance: belief.covariance.map((row, i) =>
      row.map((value, j) => options.priorCovariance[i][j] - (options.priorCovariance[i][j] - value) * retained),
    ),
  };
}

export interface BeliefLookup {
  beliefs: Belief[];
  /** More than one belief for this pair means the store holds a contradiction and says so. */
  conflict: boolean;
  reason: string | null;
}

/**
 * The store: beliefs per (observer, subject), with a contradiction kept rather than resolved.
 *
 * Two beliefs for the same pair is not a bug to be tidied away. It is the store reporting that this observer
 * has said two different things about this agent, which is exactly what a reader needs to see before
 * trusting either.
 */
export class BeliefStore {
  private readonly byPair = new Map<string, Belief[]>();

  private static key(observer: string, subject: string): string {
    return `${observer}\u0000${subject}`;
  }

  /** Seed a prior. A seed replaces any prior for the pair and leaves updates alone. */
  seed(belief: Belief): void {
    assertBeliefShape(belief, "the belief being seeded");
    if (belief.observations !== 0) {
      throw new PassportError("a seeded belief is a prior: seed a belief that rests on no observations");
    }
    const key = BeliefStore.key(belief.observer, belief.subject);
    const existing = (this.byPair.get(key) ?? []).filter((entry) => entry.observations > 0);
    this.byPair.set(key, [belief, ...existing]);
  }

  /**
   * Apply an observation.
   *
   * Returns the belief the store now holds for this observation and whether it landed as a second belief.
   * An observation whose innovation is past `CONTRADICTION_SIGMAS` is stored beside the standing belief
   * instead of replacing it: the store keeps both and the lookup reports the conflict.
   */
  observe(belief: Belief, observation: BeliefObservation, options?: { sigmas?: number }): { belief: Belief; conflict: boolean } {
    assertBeliefShape(belief, "the belief being updated");
    const sigmas = options?.sigmas ?? CONTRADICTION_SIGMAS;
    const updated = updateBelief(belief, observation);
    const distance = innovationSigmas(belief, observation);
    const key = BeliefStore.key(belief.observer, belief.subject);
    const standing = this.byPair.get(key) ?? [];
    const conflict = distance > sigmas;
    if (conflict) {
      this.byPair.set(key, [...standing, updated]);
      return { belief: updated, conflict: true };
    }
    const priors = standing.filter((entry) => entry.observations === 0);
    const others = standing.filter((entry) => entry.observations > 0 && !(entry.observations === belief.observations && entry.at === belief.at));
    this.byPair.set(key, [...priors, ...others, updated]);
    return { belief: updated, conflict: false };
  }

  lookup(observer: string, subject: string): BeliefLookup {
    const beliefs = this.byPair.get(BeliefStore.key(observer, subject)) ?? [];
    // A prior is the baseline, not a side of a disagreement: a conflict is two beliefs that both rest on
    // observations and disagree, and those are the ones a reader has to choose between.
    const observed = beliefs.filter((belief) => belief.observations > 0);
    const conflict = observed.length > 1;
    return {
      beliefs,
      conflict,
      reason: conflict
        ? `${observed.length} beliefs for ${observer} about ${subject} rest on observations and disagree: the store holds the contradiction rather than choosing between them`
        : null,
    };
  }

  all(): Belief[] {
    return [...this.byPair.values()].flat();
  }

  size(): number {
    return this.all().length;
  }
}

export interface BeliefBundle {
  typ: "seshat-belief-bundle";
  network: string;
  exported_at: string;
  beliefs: Belief[];
  /** A digest over the beliefs, so an importer can tell a bundle was edited after it was signed. */
  digest: string;
}

/** The bundle a migration carries, with a digest over exactly the beliefs it holds. */
export function exportBeliefs(store: BeliefStore, options: { network: string; now: Date }): BeliefBundle {
  const beliefs = store.all().map((belief) => ({ ...belief }));
  for (const belief of beliefs) assertBeliefShape(belief, `the belief ${belief.observer} holds about ${belief.subject}`);
  return {
    typ: "seshat-belief-bundle",
    network: options.network,
    exported_at: options.now.toISOString(),
    beliefs,
    digest: hashOf(beliefs),
  };
}

export interface BeliefConversion {
  /** The beliefs the destination can place. */
  converted: Belief[];
  /** The ones it cannot, each with the reason. Nothing is rounded up. */
  dropped: { observer: string; subject: string; reason: string }[];
  /** The distinct subjects the converted beliefs are about. */
  subjects: string[];
}

/**
 * Place a bundle's beliefs in a destination that names some observers and can resolve some subjects.
 *
 * Everything the destination cannot place is dropped with its reason rather than counted as converted: a
 * belief held by an observer the destination does not name is a belief nobody there can act on, and one about
 * a subject that does not resolve there is about an agent the destination cannot find.
 */
export function convertBeliefs(
  bundle: BeliefBundle,
  options: { observers: string[]; subjects: string[] },
): BeliefConversion {
  if (bundle.typ !== "seshat-belief-bundle") {
    throw new PassportError(`this is ${JSON.stringify(bundle.typ)}, not a belief bundle`);
  }
  if (hashOf(bundle.beliefs) !== bundle.digest) {
    throw new PassportError("the bundle's beliefs do not hash to its digest: it was edited after it was written", [
      "a conversion that trusts an edited bundle converts beliefs nobody signed for",
    ]);
  }
  const converted: Belief[] = [];
  const dropped: BeliefConversion["dropped"] = [];
  for (const belief of bundle.beliefs) {
    assertBeliefShape(belief, `the belief ${belief.observer} holds about ${belief.subject}`);
    if (!options.observers.includes(belief.observer)) {
      dropped.push({ observer: belief.observer, subject: belief.subject, reason: `${belief.observer} is not an observer this destination names` });
      continue;
    }
    if (!options.subjects.includes(belief.subject)) {
      dropped.push({ observer: belief.observer, subject: belief.subject, reason: `${belief.subject} does not resolve at this destination` });
      continue;
    }
    converted.push(belief);
  }
  return { converted, dropped, subjects: [...new Set(converted.map((belief) => belief.subject))].sort() };
}

/** Sign a bundle so a destination knows which network handed it over. */
export async function signBeliefBundle(
  bundle: BeliefBundle,
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> },
): Promise<string> {
  return await new CompactSign(new TextEncoder().encode(canonicalize({ ...bundle, iss: signer.did })))
    .setProtectedHeader({ alg: "EdDSA", typ: BELIEF_BUNDLE_TYP, kid: signer.keyId })
    .sign(signer.privateKeyJwk);
}

export interface BeliefBundleVerdict {
  valid: boolean;
  bundle: BeliefBundle | null;
  issuer: string | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/** Check a signed bundle: the signature, the type, the issuer the destination names, and the digest. */
export async function verifyBeliefBundle(
  signed: string,
  options: { networkKeyJwk: Record<string, unknown>; sourceNetworks: string[] },
): Promise<BeliefBundleVerdict> {
  const checks: BeliefBundleVerdict["checks"] = [];
  const refuse = (): BeliefBundleVerdict => ({ valid: false, bundle: null, issuer: null, checks });
  let claims: BeliefBundle & { iss: string };
  try {
    const { payload, protectedHeader } = await compactVerify(signed, options.networkKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== BELIEF_BUNDLE_TYP) {
      checks.push({ id: "type", status: "fail", detail: `the bundle's type is ${JSON.stringify(protectedHeader.typ)}, not ${BELIEF_BUNDLE_TYP}` });
      return refuse();
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as BeliefBundle & { iss: string };
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    checks.push({ id: "signature", status: "fail", detail: `the bundle did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return refuse();
  }
  const named = options.sourceNetworks.includes(claims.iss);
  checks.push({
    id: "network",
    status: named ? "pass" : "fail",
    detail: named ? `${claims.iss} is a source network this destination names` : `${claims.iss} is not a source network this destination names`,
  });
  if (!named) return refuse();
  const intact = hashOf(claims.beliefs) === claims.digest;
  checks.push({
    id: "digest",
    status: intact ? "pass" : "fail",
    detail: intact ? `${claims.beliefs.length} beliefs hash to the bundle's digest` : "the beliefs do not hash to the bundle's digest",
  });
  if (!intact) return refuse();
  const { iss: _iss, ...bundle } = claims;
  return { valid: true, bundle, issuer: claims.iss, checks };
}
