// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference reputation oracle: a platform distribution, recomputed on a stated cadence and
 * published as something a reader can check (SPEC §12.27, R-053, R-050, R-058).
 *
 * The papers put an oracle behind C4: it recomputes the platform distribution Θ_P every 24 hours and
 * publishes signed snapshots, quarterly ones into L3. Until now this repository had the receiving end
 * of that arrangement and not the sending end - §12.18 ports a score between two networks that each
 * publish parameters, and nothing here published any. A protocol whose distribution object exists only
 * in a paper cannot be run, so this module is the reference producer: it computes Θ_P from the records
 * it can see, signs the result, and states exactly what the numbers rest on.
 *
 * **The distribution is ⟨μ, σ, n, ρ^(q) for q ∈ {10,25,50,75,90}, family⟩** (R-058), and the family is
 * `empirical` because the five points are all a reader gets. The rule for each point is written down
 * rather than left to a library: linear interpolation between the order statistics at position
 * `(n-1)·q/100`, rounded half-up to two decimals. The porting reader (§12.18) interpolates between the
 * same five points, so the object this module publishes is the object that reader can invert.
 *
 * **A snapshot is a signed statement about records, not a number to be believed.** It carries the
 * distribution, the population behind it (each subject's score, weight and the ids of the records it
 * came from), and a digest over the exact record set it summarised. A reader holding the snapshot and
 * the records recomputes both scores and the distribution and gets the same digits, or the snapshot
 * fails. That is §12.9's rule applied to the oracle itself: a number nobody can recompute is a claim,
 * and this module exists so that the platform number is not one.
 *
 * **It publishes nothing rather than something invented.** No records, or records that produce no
 * counted weight at all, means no snapshot: a distribution of zeros is not a distribution, and an
 * oracle that published one would be stating that every agent on the platform scores nothing, which
 * it does not know. The cycle reports why it published nothing and the caller can say so.
 *
 * What it is not: an operator. It recomputes from records somebody else signed, it does not decide who
 * may join a platform, and it does not make the distribution honest - a population the operator
 * chooses is a distribution over that population. Those limits are stated in §12.27, where they belong, rather than implied by a green test.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, hashOf } from "./canonical.js";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import {
  NETWORK_PARAMETERS_TYP,
  PORTING_FAMILIES,
  PORTING_FORMULA,
  QUANTILE_POINTS,
  issueNetworkParameters,
  validateNetworkParameters,
  type NetworkParametersClaim,
} from "./porting.js";
import { REPUTATION_FORMULA, reputationScore, type ReputationInput } from "./reputation.js";
import type { C1CoreIdentity } from "./types.js";

/** The snapshot's `typ`, so a JWS for something else cannot be passed off as a distribution. */
export const ORACLE_SNAPSHOT_TYP = "seshat-reputation-snapshot+jws";

/** The distribution's own name and version, carried with every snapshot. */
export const PLATFORM_DISTRIBUTION_FORMULA = "seshat-platform-distribution-v1";

/** The two cadences the papers name: a recomputation every day, a signed snapshot every quarter. */
export const SNAPSHOT_CADENCES = ["daily", "quarterly"] as const;
export type SnapshotCadence = (typeof SNAPSHOT_CADENCES)[number];

/** One day, in seconds. A daily snapshot's period is exactly this wide. */
export const DAILY_PERIOD_SECONDS = 86_400;

/** The scale every number here is computed in, so no float touches a published digit. */
const SCALE = 1_000_000n;
const DECIMAL = /^\d+(?:\.\d{1,6})?$/;
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** A score as a scaled integer, or null when it is not a number between 0 and 100. */
function scaledScore(value: string): bigint | null {
  if (typeof value !== "string" || !DECIMAL.test(value)) return null;
  const [whole = "0", fraction = ""] = value.split(".");
  const scaled = BigInt(`${whole}${fraction}`) * 10n ** BigInt(6 - fraction.length);
  if (scaled < 0n || scaled > 100n * SCALE) return null;
  return scaled;
}

/** Integer division rounded half-up, for non-negative values. */
function divRound(numerator: bigint, denominator: bigint): bigint {
  if (denominator === 0n) return 0n;
  return (numerator * 2n + denominator) / (2n * denominator);
}

/** A scaled value rounded to the two decimals a score is published at. */
function round2(value: bigint): bigint {
  return divRound(value, 10_000n) * 10_000n;
}

/** A scaled value as a decimal string with the given number of places, rounded half-up. */
function formatScaled(value: bigint, places = 2): string {
  const unit = 10n ** BigInt(6 - places);
  const rounded = divRound(value, unit);
  const whole = rounded / 10n ** BigInt(places);
  const fraction = (rounded % 10n ** BigInt(places)).toString().padStart(places, "0");
  return `${whole}.${fraction}`;
}

/** Integer square root, by Newton's method, for the standard deviation. */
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

// ---------------------------------------------------------------------------------------------
// The cadence: which window a snapshot covers, worked out from the clock rather than from a run
// ---------------------------------------------------------------------------------------------

/** The most recent UTC midnight at or before `now`: the end of the day that just finished. */
export function dailyBoundary(now: Date): Date {
  const ms = now.getTime();
  return new Date(Math.floor(ms / (DAILY_PERIOD_SECONDS * 1000)) * DAILY_PERIOD_SECONDS * 1000);
}

/** Whether an instant is the first moment of a calendar quarter (January, April, July, October). */
export function isQuarterBoundary(at: Date): boolean {
  if (at.getTime() !== dailyBoundary(at).getTime()) return false;
  return at.getUTCMonth() % 3 === 0 && at.getUTCDate() === 1;
}

/** The start of the calendar quarter that `at` falls in, in UTC. */
export function quarterStart(at: Date): Date {
  const month = at.getUTCMonth() - (at.getUTCMonth() % 3);
  return new Date(Date.UTC(at.getUTCFullYear(), month, 1, 0, 0, 0, 0));
}

/** The start of the next calendar quarter after the one `at` falls in, in UTC. */
export function nextQuarterStart(at: Date): Date {
  const start = quarterStart(at);
  return new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + 3, 1, 0, 0, 0, 0));
}

/**
 * The snapshot that is due at a moment.
 *
 * One boundary produces one snapshot. Every day ends a daily period; four of those ends are also the
 * end of a calendar quarter, and on those days the snapshot is the quarterly one - the same state at
 * the same instant, labelled with the longer period it also closes, because two objects stating the
 * same numbers under two names is a way to disagree with yourself later. The quarterly snapshot is
 * what the published parameters are drawn from, which is what R-050 asks L3 to hold.
 *
 * The boundary is read from the clock, not from the previous run, so two oracles started a day apart
 * publish the same periods, and a run that was missed is caught up by running the cycle again for
 * that boundary.
 */
export interface DueSnapshot {
  cadence: SnapshotCadence;
  period: { from: Date; to: Date };
}

export function dueSnapshot(now: Date): DueSnapshot {
  const to = dailyBoundary(now);
  if (isQuarterBoundary(to)) {
    const from = quarterStart(new Date(to.getTime() - 1));
    return { cadence: "quarterly", period: { from, to } };
  }
  return { cadence: "daily", period: { from: new Date(to.getTime() - DAILY_PERIOD_SECONDS * 1000), to } };
}

// ---------------------------------------------------------------------------------------------
// The distribution
// ---------------------------------------------------------------------------------------------

/** Θ_P, as R-058 states it: the mean, the deviation, how many observations, and five points. */
export interface PlatformDistribution {
  formula: string;
  family: (typeof PORTING_FAMILIES)[number];
  mu: string;
  sigma: string;
  n: number;
  quantiles: Record<string, string>;
}

/**
 * Compute the platform distribution over a set of scores.
 *
 * The rule for a quantile, stated so a reader can recompute it without this code: sort the scores,
 * take the position `h = (n-1)·q/100`, and read between the two scores it falls between in proportion
 * to the fraction. That is the same interpolation §12.18 uses to read a rank back into a score, so
 * the parameters this produces are the ones that reader can invert. The mean is the arithmetic mean
 * and σ is the population standard deviation (divide by n, not n-1): this is the whole platform, not
 * a sample of it.
 *
 * Returns null for an empty set rather than a distribution over nothing.
 */
export function platformDistribution(scores: readonly string[]): PlatformDistribution | null {
  if (scores.length === 0) return null;
  const values: bigint[] = [];
  for (const score of scores) {
    const parsed = scaledScore(score);
    if (parsed === null) throw new PassportError("a score is not a number between 0 and 100", [JSON.stringify(score)]);
    values.push(parsed);
  }
  values.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const n = values.length;
  const count = BigInt(n);

  let sum = 0n;
  let sumOfSquares = 0n;
  for (const value of values) {
    sum += value;
    sumOfSquares += value * value;
  }
  const mu = round2(divRound(sum, count));
  // Population variance: (n·Σx² - (Σx)²) / n², at twice the score scale. Integer all the way.
  const variance = (count * sumOfSquares - sum * sum) / (count * count);
  const sigma = round2(isqrt(variance));

  const quantiles: Record<string, string> = {};
  for (const point of QUANTILE_POINTS) {
    const numerator = BigInt(n - 1) * BigInt(point);
    const lower = Number(numerator / 100n);
    const remainder = numerator % 100n;
    const below = values[lower] as bigint;
    const above = values[Math.min(lower + 1, n - 1)] as bigint;
    const value = below + divRound((above - below) * remainder, 100n);
    quantiles[String(point)] = formatScaled(round2(value));
  }

  return {
    formula: PLATFORM_DISTRIBUTION_FORMULA,
    family: "empirical",
    mu: formatScaled(mu),
    sigma: formatScaled(sigma),
    n,
    quantiles,
  };
}

/** What is wrong with a distribution, as a list. Empty means a reader can compute with it. */
export function validateDistribution(distribution: unknown): string[] {
  const issues: string[] = [];
  if (distribution === null || typeof distribution !== "object" || Array.isArray(distribution)) {
    return ["the distribution must be an object"];
  }
  const d = distribution as Record<string, unknown>;
  if (d.formula !== PLATFORM_DISTRIBUTION_FORMULA) {
    issues.push(`formula must be ${PLATFORM_DISTRIBUTION_FORMULA}: another formula is another distribution`);
  }
  if (typeof d.family !== "string" || !(PORTING_FAMILIES as readonly string[]).includes(d.family)) {
    issues.push(`family must be one of ${PORTING_FAMILIES.join(", ")}`);
  }
  for (const key of ["mu", "sigma"] as const) {
    if (typeof d[key] !== "string" || !DECIMAL.test(d[key] as string)) issues.push(`${key} must be a decimal string`);
  }
  if (!Number.isSafeInteger(d.n) || (d.n as number) <= 0) issues.push("n must be a positive whole number of observations");
  const quantiles = d.quantiles;
  if (quantiles === null || typeof quantiles !== "object" || Array.isArray(quantiles)) {
    issues.push("quantiles must be an object keyed by point");
  } else {
    const table = quantiles as Record<string, unknown>;
    for (const point of QUANTILE_POINTS) {
      if (typeof table[String(point)] !== "string" || !DECIMAL.test(table[String(point)] as string)) {
        issues.push(`quantiles.${point} must be a decimal string`);
      }
    }
    for (const key of Object.keys(table)) {
      if (!(QUANTILE_POINTS as readonly number[]).includes(Number(key))) {
        issues.push(`quantiles.${key} is not one of the points the papers name`);
      }
    }
    const ordered = QUANTILE_POINTS.map((point) => Number(table[String(point)] ?? Number.NaN));
    for (let index = 1; index < ordered.length; index += 1) {
      const lower = ordered[index - 1] as number;
      const upper = ordered[index] as number;
      if (Number.isFinite(lower) && Number.isFinite(upper) && upper < lower) {
        issues.push("the quantiles must not decrease: a distribution whose 90th point is below its 10th is not a distribution");
        break;
      }
    }
  }
  return issues;
}

// ---------------------------------------------------------------------------------------------
// The snapshot
// ---------------------------------------------------------------------------------------------

/** One subject in the population, with the records its score came from. */
export interface SnapshotSubject {
  did: string;
  score: string;
  counted: number;
  /** The exact weight the score was computed from, scaled by 10^6. */
  weight: string;
  /** The ids of every record about this subject that the oracle held, counted or not. */
  inputs: string[];
}

/** A log the oracle verified, named by what a reader needs to find and check it. */
export interface VerifiedLog {
  subject: string;
  head: string;
  length: number;
}

/** What a snapshot states. Everything in it is recomputable from the records it names. */
export interface SnapshotClaims {
  /** The oracle that computed and signed it. */
  iss: string;
  /** The network whose distribution it is. A distribution belongs to a population, and the population is named. */
  network: { did: string; name: string };
  /** The snapshot's own id: the hash of these claims, so a snapshot cannot be re-pointed at other numbers. */
  id: string;
  cadence: SnapshotCadence;
  /** The window this computation closes. A daily one is exactly 24 hours wide. */
  period: { from: string; to: string };
  /** The instant the state was read: the end of the period. Scores decay to here, so a reader gets the same digits. */
  as_of: string;
  /** The snapshot this one follows, or null for the first. */
  previous: string | null;
  distribution: PlatformDistribution;
  population: { n: number; subjects: SnapshotSubject[] };
  /** What the numbers rest on: the record set, by digest, and the logs, by their heads. */
  evidence: { inputs_digest: string; inputs_count: number; logs_digest: string; logs_count: number };
  formulas: { reputation: string; distribution: string };
}

const SNAPSHOT_MEMBERS = new Set([
  "iss",
  "network",
  "id",
  "cadence",
  "period",
  "as_of",
  "previous",
  "distribution",
  "population",
  "evidence",
  "formulas",
]);

/** What is wrong with a snapshot's shape, as a list. Empty means it may be signed. */
export function validateSnapshotClaims(claims: unknown): string[] {
  const issues: string[] = [];
  if (claims === null || typeof claims !== "object" || Array.isArray(claims)) return ["the snapshot must be an object"];
  const c = claims as Record<string, unknown>;
  for (const key of Object.keys(c)) {
    if (!SNAPSHOT_MEMBERS.has(key)) issues.push(`${key} is not a member of a snapshot`);
  }
  if (!isDidSeshat(c.iss)) issues.push("iss must be the oracle's did:seshat identifier");
  const network = c.network as Record<string, unknown> | undefined;
  if (network === undefined || network === null || typeof network !== "object") {
    issues.push("network must name the network the distribution belongs to");
  } else {
    if (!isDidSeshat(network.did)) issues.push("network.did must be a did:seshat identifier");
    if (typeof network.name !== "string" || network.name.trim() === "") issues.push("network.name must be a non-empty name");
  }
  if (typeof c.cadence !== "string" || !(SNAPSHOT_CADENCES as readonly string[]).includes(c.cadence)) {
    issues.push(`cadence must be one of ${SNAPSHOT_CADENCES.join(", ")}`);
  }
  const period = c.period as Record<string, unknown> | undefined;
  if (period === undefined || period === null || typeof period !== "object") {
    issues.push("period must state the window the snapshot closes");
  } else {
    for (const key of ["from", "to"] as const) {
      if (typeof period[key] !== "string" || !ISO_DATETIME.test(period[key] as string)) {
        issues.push(`period.${key} must be an RFC 3339 timestamp with an offset`);
      }
    }
    const from = Date.parse(String(period.from));
    const to = Date.parse(String(period.to));
    if (Number.isFinite(from) && Number.isFinite(to)) {
      if (to <= from) issues.push("the period must end after it starts");
      const width = (to - from) / 1000;
      if (c.cadence === "daily" && width !== DAILY_PERIOD_SECONDS) {
        issues.push(`a daily period is ${DAILY_PERIOD_SECONDS} seconds wide, and this one is ${width}`);
      }
      if (c.cadence === "quarterly") {
        const expected = (nextQuarterStart(new Date(from)).getTime() - quarterStart(new Date(from)).getTime()) / 1000;
        if (!isQuarterBoundary(new Date(from)) || width !== expected) {
          issues.push("a quarterly period is one calendar quarter, and this one is not");
        }
      }
    }
  }
  if (typeof c.as_of !== "string" || !ISO_DATETIME.test(c.as_of)) {
    issues.push("as_of must be an RFC 3339 timestamp with an offset");
  } else if (period !== undefined && period !== null && typeof period.to === "string" && c.as_of !== period.to) {
    issues.push("as_of must be the end of the period: the state is read when the window closes, not at the moment the job ran");
  }
  if (c.previous !== null && typeof c.previous !== "string") issues.push("previous must be a snapshot id or null");
  if (c.formulas === null || typeof c.formulas !== "object") {
    issues.push("formulas must name the formulas the numbers came from");
  } else {
    const formulas = c.formulas as Record<string, unknown>;
    if (formulas.reputation !== REPUTATION_FORMULA) issues.push(`formulas.reputation must be ${REPUTATION_FORMULA}`);
    if (formulas.distribution !== PLATFORM_DISTRIBUTION_FORMULA) {
      issues.push(`formulas.distribution must be ${PLATFORM_DISTRIBUTION_FORMULA}`);
    }
  }
  issues.push(...validateDistribution(c.distribution));
  const population = c.population as Record<string, unknown> | undefined;
  if (population === undefined || population === null || typeof population !== "object") {
    issues.push("population must state the subjects the distribution was computed over");
  } else {
    if (!Number.isSafeInteger(population.n) || (population.n as number) <= 0) {
      issues.push("population.n must be a positive whole number");
    }
    const subjects = population.subjects;
    if (!Array.isArray(subjects) || subjects.length === 0) {
      issues.push("population.subjects must name at least one subject");
    } else {
      if (population.n !== subjects.length) issues.push("population.n must equal the number of subjects listed");
      const seen = new Set<string>();
      for (const subject of subjects as Record<string, unknown>[]) {
        if (!isDidSeshat(subject.did)) issues.push("a subject is not a did:seshat identifier");
        if (seen.has(String(subject.did))) issues.push(`${subject.did} appears twice in the population`);
        seen.add(String(subject.did));
        if (typeof subject.score !== "string" || scaledScore(subject.score) === null) {
          issues.push(`${subject.did}: score must be a decimal string between 0 and 100`);
        }
        if (!Number.isSafeInteger(subject.counted) || (subject.counted as number) < 0) {
          issues.push(`${subject.did}: counted must be a non-negative whole number`);
        }
        if (typeof subject.weight !== "string" || !/^\d+$/.test(subject.weight)) {
          issues.push(`${subject.did}: weight must be a whole number as a string`);
        }
        if (!Array.isArray(subject.inputs) || (subject.inputs as unknown[]).some((id) => typeof id !== "string")) {
          issues.push(`${subject.did}: inputs must be a list of record ids`);
        }
      }
    }
    const distribution = c.distribution as Record<string, unknown> | undefined;
    if (distribution && typeof distribution.n === "number" && population.n !== distribution.n) {
      issues.push("the distribution's n must be the size of the population it was computed over");
    }
  }
  const evidence = c.evidence as Record<string, unknown> | undefined;
  if (evidence === undefined || evidence === null || typeof evidence !== "object") {
    issues.push("evidence must name the record set the numbers rest on");
  } else {
    if (typeof evidence.inputs_digest !== "string" || evidence.inputs_digest.length !== 64) {
      issues.push("evidence.inputs_digest must be a SHA3-256 digest");
    }
    if (!Number.isSafeInteger(evidence.inputs_count) || (evidence.inputs_count as number) < 0) {
      issues.push("evidence.inputs_count must be a non-negative whole number");
    }
    if (typeof evidence.logs_digest !== "string" || evidence.logs_digest.length !== 64) {
      issues.push("evidence.logs_digest must be a SHA3-256 digest");
    }
    if (!Number.isSafeInteger(evidence.logs_count) || (evidence.logs_count as number) < 0) {
      issues.push("evidence.logs_count must be a non-negative whole number");
    }
  }
  return issues;
}

/** The digest of a record set: the same records in any order give the same digest. */
export function inputsDigest(inputs: readonly ReputationInput[]): string {
  const sorted = [...inputs]
    .map((input) => canonicalize(input))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return hashOf(sorted.map((text) => JSON.parse(text) as unknown));
}

/** The digest of a set of verified logs, by the three facts a reader needs to find each one. */
export function logsDigest(logs: readonly VerifiedLog[]): string {
  const sorted = [...logs]
    .map((log) => ({ subject: log.subject, head: log.head, length: log.length }))
    .sort((a, b) => (a.subject < b.subject ? -1 : a.subject > b.subject ? 1 : 0));
  return hashOf(sorted);
}

/** Everything a snapshot is computed from: the records and the logs the oracle has verified. */
export interface OracleRecords {
  inputs: readonly ReputationInput[];
  logs: readonly VerifiedLog[];
}

/** The claim body whose hash is the snapshot's id: the claims without the id. */
function snapshotBody(claims: SnapshotClaims): Omit<SnapshotClaims, "id"> {
  const { id: _id, ...body } = claims;
  return body;
}

/** The id a snapshot's claims hash to. */
export function snapshotId(claims: SnapshotClaims): string {
  return hashOf(snapshotBody(claims));
}

export interface BuildSnapshotOptions {
  /** The oracle that will sign it. */
  oracle: string;
  /** The network whose population this is. */
  network: { did: string; name: string };
  cadence: SnapshotCadence;
  period: { from: Date; to: Date };
  /** The snapshot this one follows, or null. */
  previous?: string | null;
  records: OracleRecords;
}

/**
 * Build a snapshot's claims from the records, or return null when there is nothing to publish.
 *
 * The population is every subject the oracle holds a record about: an agent with a verified log and
 * no attestations is on the platform and scores 0.00, which is a fact about the platform rather than
 * an error. A subject's score is §12.9's reputation score read at `as_of`, so a reader recomputes it
 * with the same instant and gets the same digits.
 *
 * Null is the honest answer in two cases: no records at all, and records that produce no counted
 * weight anywhere. Publishing a distribution of zeros would state that the whole platform scores
 * nothing, and this module does not know that - it knows it has seen nothing worth counting.
 */
export function buildSnapshot(options: BuildSnapshotOptions): SnapshotClaims | null {
  const asOf = options.period.to;
  const asOfIso = asOf.toISOString();
  const inputs = options.records.inputs;
  const logs = options.records.logs;
  if (inputs.length === 0 && logs.length === 0) return null;

  const subjects = new Set<string>();
  for (const input of inputs) subjects.add(input.subject_did);
  for (const log of logs) subjects.add(log.subject);
  const ordered = [...subjects].sort();

  const bySubject = new Map<string, ReputationInput[]>();
  for (const input of inputs) {
    const list = bySubject.get(input.subject_did) ?? [];
    list.push(input);
    bySubject.set(input.subject_did, list);
  }

  let anyWeight = false;
  const population: SnapshotSubject[] = [];
  for (const subject of ordered) {
    const about = bySubject.get(subject) ?? [];
    // The whole set, not the subject's slice: §12.9's circularity rule needs the edges in both
    // directions, and a score computed from one side of a pair would count a loop the rule exists to
    // refuse. `reputationScore` filters by subject itself.
    const score = reputationScore(inputs, { subject, now: asOf });
    if (score.counted > 0) anyWeight = true;
    population.push({
      did: subject,
      score: score.score,
      counted: score.counted,
      weight: score.weight,
      inputs: about.map((input) => input.id).sort(),
    });
  }
  if (!anyWeight) return null;

  const distribution = platformDistribution(population.map((subject) => subject.score));
  if (distribution === null) return null;

  const claims: SnapshotClaims = {
    iss: options.oracle,
    network: { did: options.network.did, name: options.network.name },
    id: "",
    cadence: options.cadence,
    period: { from: options.period.from.toISOString(), to: asOfIso },
    as_of: asOfIso,
    previous: options.previous ?? null,
    distribution,
    population: { n: population.length, subjects: population },
    evidence: {
      inputs_digest: inputsDigest(inputs),
      inputs_count: inputs.length,
      logs_digest: logsDigest(logs),
      logs_count: logs.length,
    },
    formulas: { reputation: REPUTATION_FORMULA, distribution: PLATFORM_DISTRIBUTION_FORMULA },
  };
  claims.id = snapshotId(claims);
  const issues = validateSnapshotClaims(claims);
  if (issues.length > 0) throw new PassportError("the snapshot cannot be published", issues);
  return claims;
}

export interface IssueSnapshotOptions extends BuildSnapshotOptions {
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
}

/** Build and sign a snapshot. Returns the claims and the compact JWS. */
export async function issueSnapshot(options: IssueSnapshotOptions): Promise<{ claims: SnapshotClaims; jws: string } | null> {
  const claims = buildSnapshot(options);
  if (claims === null) return null;
  if (claims.iss !== options.signer.did) {
    throw new PassportError("the snapshot cannot be published", ["the oracle named in the claims must be the one that signs them"]);
  }
  const jws = await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: ORACLE_SNAPSHOT_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
  return { claims, jws };
}

/** Read a snapshot out of a compact JWS without verifying it. */
export function decodeSnapshot(jws: string): { claims: SnapshotClaims; header: Record<string, unknown> } {
  if (typeof jws !== "string") throw new PassportError("a snapshot must be a compact JWS");
  let header: Record<string, unknown>;
  let claims: unknown;
  try {
    header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    claims = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("the snapshot is not a compact JWS");
  }
  const issues = validateSnapshotClaims(claims);
  if (issues.length > 0) throw new PassportError("the snapshot is malformed", issues);
  return { claims: claims as SnapshotClaims, header };
}

// ---------------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------------

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface SnapshotVerdict {
  valid: boolean;
  claims: SnapshotClaims | null;
  /** The distribution recomputed from the records in hand, which is the number a reader should use. */
  recomputed: PlatformDistribution | null;
  checks: CheckResult[];
  errors: string[];
}

export interface VerifySnapshotOptions {
  snapshot: string;
  /** The oracle's card, which is the only thing that says whose key signed it. */
  oracleCard: string;
  /** The records the reader holds. A distribution is checked against the records behind it, not on its own. */
  records: OracleRecords;
  /** The reader's clock. Freshness is the reader's policy, not the oracle's promise. */
  now?: Date;
  /** How old a snapshot may be before this reader refuses it. Absent means the age is reported, not refused. */
  maxAgeSeconds?: number;
}

/** The C1 payload inside a card. */
function cardPayload(card: string): C1CoreIdentity | null {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as { layer?: unknown };
    return (body.layer ?? null) as C1CoreIdentity | null;
  } catch {
    return null;
  }
}

/** What a reader can say about a snapshot without the records behind it. */
export interface SnapshotAuthenticity {
  valid: boolean;
  claims: SnapshotClaims | null;
  checks: CheckResult[];
  errors: string[];
}

/**
 * The part of a snapshot check that needs nothing but the snapshot and the oracle's card: the shape,
 * the signature, the id and the period.
 *
 * It is separate from `verifySnapshot` because an L3 stores a snapshot without holding the records
 * it was computed from (R-050): what it can check is that the oracle signed this object, that the
 * object is the one whose id it states, and that it closes the window it claims. The numbers are a
 * reader's check, and a store that pretended to make it would be claiming a look it never took.
 */
export async function verifySnapshotAuthenticity(options: { snapshot: string; oracleCard: string }): Promise<SnapshotAuthenticity> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  let decoded: { claims: SnapshotClaims; header: Record<string, unknown> };
  try {
    decoded = decodeSnapshot(options.snapshot);
  } catch (error) {
    fail("snapshot-shape", error instanceof Error ? error.message : "the snapshot cannot be read");
    return { valid: false, claims: null, checks, errors };
  }
  const claims = decoded.claims;
  const issues = validateSnapshotClaims(claims);
  if (issues.length > 0) {
    fail("snapshot-shape", issues.join("; "));
    return { valid: false, claims: null, checks, errors };
  }
  checks.push({ id: "snapshot-shape", status: "pass", detail: "every member of a snapshot is present and well formed" });

  // The signature.
  let kid: { did: string; fragment: string };
  try {
    kid = parseKeyId(typeof decoded.header.kid === "string" ? decoded.header.kid : "");
  } catch {
    fail("snapshot-signature", "the snapshot's kid is unreadable, so nobody can tell whose key signed it");
    return { valid: false, claims, checks, errors };
  }
  if (kid.did !== claims.iss) {
    fail("snapshot-signature", `the snapshot says ${claims.iss} published it and a key of ${kid.did} signed it`);
    return { valid: false, claims, checks, errors };
  }
  const payload = cardPayload(options.oracleCard);
  const cardSubject = payload?.did ?? null;
  if (payload === null || cardSubject !== claims.iss) {
    fail("snapshot-signature", `the card in hand is for ${JSON.stringify(cardSubject)}, and the snapshot is signed by ${claims.iss}`);
    return { valid: false, claims, checks, errors };
  }
  const key = findKey(payload, kid.fragment, { at: new Date(claims.as_of) });
  if (!key) {
    fail("snapshot-signature", `${kid.fragment} is not a key ${claims.iss} held at ${claims.as_of}`);
    return { valid: false, claims, checks, errors };
  }
  try {
    await compactVerify(options.snapshot, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch {
    fail("snapshot-signature", "the snapshot does not verify against the oracle's key");
    return { valid: false, claims, checks, errors };
  }
  checks.push({ id: "snapshot-signature", status: "pass", detail: `signed by ${claims.iss} with ${kid.fragment}` });

  // 2. The snapshot's own identity and period.
  const recomputedId = snapshotId(claims);
  if (recomputedId !== claims.id) {
    fail("snapshot-id", `the snapshot's id is ${claims.id}, and its claims hash to ${recomputedId}: the numbers were changed after it was signed`);
  } else {
    checks.push({ id: "snapshot-id", status: "pass", detail: `id ${claims.id}` });
  }
  const from = Date.parse(claims.period.from);
  const to = Date.parse(claims.period.to);
  const width = (to - from) / 1000;
  const expectedWidth =
    claims.cadence === "daily"
      ? DAILY_PERIOD_SECONDS
      : (nextQuarterStart(new Date(from)).getTime() - quarterStart(new Date(from)).getTime()) / 1000;
  if (width !== expectedWidth) {
    fail("snapshot-period", `a ${claims.cadence} period is ${expectedWidth} seconds wide, and this one states ${width}`);
  } else if (dailyBoundary(new Date(to)).getTime() !== to) {
    fail("snapshot-period", `the period ends at ${claims.period.to}, which is not a day boundary: a snapshot closes a window, it does not stop mid-day`);
  } else {
    checks.push({
      id: "snapshot-period",
      status: "pass",
      detail: `${claims.cadence} period ${claims.period.from} to ${claims.period.to}, ${width} seconds`,
    });
  }

  return { valid: checks.every((check) => check.status === "pass"), claims, checks, errors };
}

/**
 * Check a snapshot: its signature, its period, and whether its numbers are the ones its records give.
 *
 * The order is deliberate. The signature first, because nothing else in a snapshot is worth reading
 * until the oracle's key is known to have signed it. The period next, because a snapshot that states
 * a window it does not cover is a snapshot about a different question. Then the records: the digest
 * has to be the record set in hand, and every score and the distribution are recomputed from those
 * records at the snapshot's own `as_of`. A reader that holds a different set is told so plainly
 * rather than shown a number it cannot check.
 */
export async function verifySnapshot(options: VerifySnapshotOptions): Promise<SnapshotVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict: SnapshotVerdict = { valid: false, claims: null, recomputed: null, checks, errors };
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };

  let decoded: { claims: SnapshotClaims; header: Record<string, unknown> };
  try {
    decoded = decodeSnapshot(options.snapshot);
  } catch (error) {
    fail("snapshot-shape", error instanceof Error ? error.message : "the snapshot cannot be read");
    return verdict;
  }
  const claims = decoded.claims;
  verdict.claims = claims;

  // 1-2. The signature, the snapshot's own id and its period, which need nothing but the card.
  const authenticity = await verifySnapshotAuthenticity({ snapshot: options.snapshot, oracleCard: options.oracleCard });
  checks.push(...authenticity.checks);
  errors.push(...authenticity.errors);
  if (!authenticity.valid) return verdict;
  const to = Date.parse(claims.period.to);

  // 3. Freshness, when the reader has a policy for it.
  if (options.maxAgeSeconds !== undefined) {
    const now = (options.now ?? new Date()).getTime();
    const age = (now - to) / 1000;
    if (age > options.maxAgeSeconds) {
      fail("snapshot-freshness", `the snapshot closes a period that ended ${Math.round(age)} seconds ago, past this reader's ${options.maxAgeSeconds}`);
    } else if (age < -60) {
      fail("snapshot-freshness", "the snapshot closes a period that has not ended yet on this reader's clock");
    } else {
      checks.push({ id: "snapshot-freshness", status: "pass", detail: `${Math.round(age)} seconds old` });
    }
  } else {
    checks.push({ id: "snapshot-freshness", status: "skipped", detail: "this reader sets no age limit on a snapshot" });
  }

  // 4. The records in hand are the records it summarised.
  const heldInputsDigest = inputsDigest(options.records.inputs);
  const heldLogsDigest = logsDigest(options.records.logs);
  if (heldInputsDigest !== claims.evidence.inputs_digest) {
    fail(
      "snapshot-evidence",
      `the snapshot summarises ${claims.evidence.inputs_count} records (digest ${claims.evidence.inputs_digest}), and ${options.records.inputs.length} are in hand (digest ${heldInputsDigest}): a distribution can only be checked against the records it was computed from`,
    );
    return verdict;
  }
  if (heldLogsDigest !== claims.evidence.logs_digest) {
    fail(
      "snapshot-evidence",
      `the snapshot summarises ${claims.evidence.logs_count} logs (digest ${claims.evidence.logs_digest}), and the logs in hand digest to ${heldLogsDigest}`,
    );
    return verdict;
  }
  checks.push({
    id: "snapshot-evidence",
    status: "pass",
    detail: `${options.records.inputs.length} records and ${options.records.logs.length} logs, the set the snapshot names`,
  });

  // 5. Every subject's score, recomputed at the snapshot's own instant.
  const bySubject = new Map<string, ReputationInput[]>();
  for (const input of options.records.inputs) {
    const list = bySubject.get(input.subject_did) ?? [];
    list.push(input);
    bySubject.set(input.subject_did, list);
  }
  const mismatches: string[] = [];
  for (const subject of claims.population.subjects) {
    const about = bySubject.get(subject.did) ?? [];
    const score = reputationScore(options.records.inputs, { subject: subject.did, now: new Date(claims.as_of) });
    if (score.score !== subject.score || score.counted !== subject.counted || score.weight !== subject.weight) {
      mismatches.push(
        `${subject.did}: stated ${subject.score} from ${subject.counted} records (weight ${subject.weight}), recomputed ${score.score} from ${score.counted} (weight ${score.weight})`,
      );
    }
    const listed = [...subject.inputs].sort().join(",");
    const held = about.map((input) => input.id).sort().join(",");
    if (listed !== held) mismatches.push(`${subject.did}: the snapshot lists other record ids than the ones in hand`);
  }
  if (mismatches.length > 0) {
    fail("snapshot-scores", mismatches.slice(0, 5).join("; ") + (mismatches.length > 5 ? `; and ${mismatches.length - 5} more` : ""));
  } else {
    checks.push({
      id: "snapshot-scores",
      status: "pass",
      detail: `${claims.population.subjects.length} scores recomputed from the records at ${claims.as_of}`,
    });
  }

  // 6. The distribution, recomputed from the recomputed scores.
  const recomputed = platformDistribution(
    claims.population.subjects.map(
      (subject) => reputationScore(options.records.inputs, { subject: subject.did, now: new Date(claims.as_of) }).score,
    ),
  );
  verdict.recomputed = recomputed;
  if (recomputed === null) {
    fail("snapshot-distribution", "the records in hand produce no distribution");
  } else if (canonicalize(recomputed) !== canonicalize(claims.distribution)) {
    fail(
      "snapshot-distribution",
      `the snapshot states ${describeDistribution(claims.distribution)}, and the records give ${describeDistribution(recomputed)}`,
    );
  } else {
    checks.push({ id: "snapshot-distribution", status: "pass", detail: describeDistribution(recomputed) });
  }

  verdict.valid = errors.length === 0;
  return verdict;
}

/** A distribution as one line, for a check's detail. */
export function describeDistribution(distribution: PlatformDistribution): string {
  const points = QUANTILE_POINTS.map((point) => `p${point} ${distribution.quantiles[String(point)]}`).join(", ");
  return `μ ${distribution.mu}, σ ${distribution.sigma}, n ${distribution.n}, ${points}`;
}

// ---------------------------------------------------------------------------------------------
// The parameters a porter reads
// ---------------------------------------------------------------------------------------------

export interface IssueParametersFromSnapshotOptions {
  /** The network's own identity: R-058 has the network publish its parameters, not the oracle. */
  network: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  name: string;
  snapshot: SnapshotClaims;
  now: Date;
}

/**
 * Publish the snapshot's distribution as the parameters object §12.18 already reads.
 *
 * The two objects are the same numbers under two names on purpose: a porter consumes
 * `seshat-network-parameters+jws`, and the snapshot is what those numbers rest on. The oracle that
 * computes a distribution and the network that publishes it are usually two keys, so this function
 * takes the network's signer and refuses a snapshot that belongs to another network - parameters
 * signed for a population that is not the signer's would be a network publishing someone else's
 * distribution.
 */
export async function issueParametersFromSnapshot(options: IssueParametersFromSnapshotOptions): Promise<string> {
  if (options.snapshot.network.did !== options.network.did) {
    throw new PassportError("the parameters cannot be published", [
      `the snapshot is about ${options.snapshot.network.did}, and ${options.network.did} would be signing it`,
    ]);
  }
  const distribution = options.snapshot.distribution;
  return await issueNetworkParameters({
    network: options.network,
    name: options.name,
    mu: distribution.mu,
    sigma: distribution.sigma,
    n: distribution.n,
    quantiles: distribution.quantiles,
    now: options.now,
  });
}

export interface VerifyParametersOptions {
  parameters: string;
  snapshot: SnapshotClaims;
  /** The network's card: the parameters are the network's statement, so its key is what signs them. */
  networkCard: string;
}

/**
 * Check that a parameters object is the snapshot's distribution, published by the network.
 *
 * This is the join between the two halves: a porter trusts a network's parameters because the network
 * signed them, and this check adds the one thing a signature cannot say - that the numbers are the
 * ones the oracle computed from the records, rather than a second set the network preferred.
 */
export async function verifyParametersAgainstSnapshot(options: VerifyParametersOptions): Promise<{ valid: boolean; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  let claim: NetworkParametersClaim;
  let header: Record<string, unknown>;
  try {
    const decoded = JSON.parse(Buffer.from(options.parameters.split(".")[1] as string, "base64url").toString("utf8")) as unknown;
    const issues = validateNetworkParameters(decoded);
    if (issues.length > 0) throw new PassportError("the parameters are malformed", issues);
    claim = decoded as NetworkParametersClaim;
    header = JSON.parse(Buffer.from(options.parameters.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    if (header.typ !== NETWORK_PARAMETERS_TYP) throw new PassportError(`this is not a ${NETWORK_PARAMETERS_TYP}`);
  } catch (error) {
    fail("parameters-shape", error instanceof Error ? error.message : "the parameters cannot be read");
    return { valid: false, checks, errors };
  }
  if (claim.iss !== options.snapshot.network.did) {
    fail("parameters-network", `the parameters are published by ${claim.iss}, and the snapshot is about ${options.snapshot.network.did}`);
  }
  if (claim.network !== options.snapshot.network.name) {
    fail("parameters-network", `the parameters name the network ${JSON.stringify(claim.network)}, and the snapshot ${JSON.stringify(options.snapshot.network.name)}`);
  }
  const payload = cardPayload(options.networkCard);
  if (payload === null || payload.did !== claim.iss) {
    fail("parameters-signature", `the card in hand is not ${claim.iss}'s`);
    return { valid: false, checks, errors };
  }
  let kid: { did: string; fragment: string };
  try {
    kid = parseKeyId(typeof header.kid === "string" ? header.kid : "");
  } catch {
    fail("parameters-signature", "the parameters' kid is unreadable");
    return { valid: false, checks, errors };
  }
  const key = findKey(payload, kid.fragment, { at: new Date(claim.published_at) });
  if (!key || kid.did !== claim.iss) {
    fail("parameters-signature", `${kid.fragment} is not a key ${claim.iss} held at ${claim.published_at}`);
    return { valid: false, checks, errors };
  }
  try {
    await compactVerify(options.parameters, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch {
    fail("parameters-signature", "the parameters do not verify against the network's key");
    return { valid: false, checks, errors };
  }
  checks.push({ id: "parameters-signature", status: "pass", detail: `signed by ${claim.iss}` });
  const distribution = options.snapshot.distribution;
  const same =
    claim.mu === distribution.mu &&
    claim.sigma === distribution.sigma &&
    claim.n === distribution.n &&
    QUANTILE_POINTS.every((point) => claim.quantiles[String(point)] === distribution.quantiles[String(point)]);
  if (!same) {
    fail(
      "parameters-distribution",
      `the parameters state μ ${claim.mu}, σ ${claim.sigma}, n ${claim.n} with p10 ${claim.quantiles["10"]}, and the snapshot states ${describeDistribution(distribution)}`,
    );
  } else {
    checks.push({ id: "parameters-distribution", status: "pass", detail: describeDistribution(distribution) });
  }
  return { valid: errors.length === 0, checks, errors };
}

/** The digest of a parameters object, as a migration credential names the parameters it used. */
export function parametersDigest(claim: NetworkParametersClaim): string {
  return hashOf(claim);
}
