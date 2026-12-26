// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Porting a reputation between networks, by calibration rather than by copying (SPEC §12.18, R-057 and
 * R-058).
 *
 * A score of 0.8 means "top of this network" or "middle of that one", and copying the number across
 * moves an agent up or down a distribution it never stood in. The papers' answer is the quantile map:
 * read the agent's rank in the network it worked in, carry the rank across, and read the score at that
 * rank in the network it is moving to -
 *
 *     s_B^ported(a) = F_B^-1(Rank_A(a) * gamma)
 *
 * with gamma below 1 for the paper's less-than-ideal conditions, because a rank earned in one network
 * is evidence in another and not proof.
 *
 * **Where the distributions come from: the networks themselves, and nobody else.** Each network
 * publishes its own parameters as a signed object - the network, the formula version, the family, and
 * the five quantiles the papers name. A verifier ports between two networks only when it holds both
 * objects and can check both signatures. No parameters means no porting, and the score stays a claim by
 * whoever ported it, which is the same rule §12.9 applies to every number a verifier cannot recompute.
 *
 * This module computes from the published quantiles by linear interpolation between them, which is the
 * one reading that needs nothing beyond what the object carries. A family this verifier cannot compute
 * from those five points is refused rather than approximated: an approximation nobody published is a
 * number nobody can reproduce.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import type { C1CoreIdentity } from "./types.js";

/** The parameters object's `typ`. */
export const NETWORK_PARAMETERS_TYP = "seshat-network-parameters+jws";

/** The formula's name and version, as §12.9 and §12.11 do for theirs. */
export const PORTING_FORMULA = "seshat-quantile-porting-v1";

/** The families this verifier can compute from the published quantiles alone. */
export const PORTING_FAMILIES = ["empirical"] as const;
export type PortingFamily = (typeof PORTING_FAMILIES)[number];

/** The quantile points the papers name (R-058). */
export const QUANTILE_POINTS = [10, 25, 50, 75, 90] as const;

/** The paper's three conditions, as the three values of gamma. */
export const PORTING_GAMMAS = ["1.00", "0.85", "0.70"] as const;

export interface NetworkParametersClaim {
  /** The network that publishes these parameters. */
  iss: string;
  /** The network's own name for itself, so two networks with the same DID cannot be confused. */
  network: string;
  /** The formula these parameters are for. A verifier refuses parameters for another one. */
  formula: string;
  /** The distribution family. Only what can be computed from the five quantiles is accepted. */
  family: PortingFamily;
  /** The mean and standard deviation, carried as the papers state them, and used by nothing here. */
  mu: string;
  sigma: string;
  /** How many observations the parameters rest on. */
  n: number;
  /** The quantiles, keyed by their point: {"10": "...", ...}. */
  quantiles: Record<string, string>;
  /** When the network published them, RFC 3339 with an offset. */
  published_at: string;
}

const ALLOWED_MEMBERS = new Set(["iss", "network", "formula", "family", "mu", "sigma", "n", "quantiles", "published_at"]);
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const DECIMAL = /^-?\d+(?:\.\d{1,6})?$/;

/** Problems with a parameters claim, as a list. */
export function validateNetworkParameters(claim: unknown): string[] {
  const issues: string[] = [];
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) return ["the parameters must be an object"];
  const c = claim as Record<string, unknown>;
  if (!isDidSeshat(c.iss)) issues.push("iss must be the publishing network's did:seshat identifier");
  if (typeof c.network !== "string" || c.network.trim() === "") issues.push("network must be a non-empty name");
  if (c.formula !== PORTING_FORMULA) {
    issues.push(`formula must be ${PORTING_FORMULA}: parameters for another formula answer another question`);
  }
  if (typeof c.family !== "string" || !(PORTING_FAMILIES as readonly string[]).includes(c.family)) {
    issues.push(
      `family must be one of ${PORTING_FAMILIES.join(", ")}: a distribution this verifier cannot compute from the published quantiles is refused rather than approximated`,
    );
  }
  for (const key of ["mu", "sigma"] as const) {
    if (typeof c[key] !== "string" || !DECIMAL.test(c[key] as string)) issues.push(`${key} must be a decimal string`);
  }
  if (!Number.isSafeInteger(c.n) || (c.n as number) <= 0) issues.push("n must be a positive whole number of observations");
  const quantiles = c.quantiles;
  if (quantiles === null || typeof quantiles !== "object" || Array.isArray(quantiles)) {
    issues.push("quantiles must be an object keyed by point");
  } else {
    const table = quantiles as Record<string, unknown>;
    for (const point of QUANTILE_POINTS) {
      const value = table[String(point)];
      if (typeof value !== "string" || !DECIMAL.test(value)) {
        issues.push(`quantiles.${point} must be a decimal string: the papers name five points and a porting that guesses the rest is not calibration`);
      }
    }
    for (const key of Object.keys(table)) {
      if (!(QUANTILE_POINTS as readonly number[]).includes(Number(key))) {
        issues.push(`quantiles.${key} is not one of the points the papers name`);
      }
    }
    const ordered = QUANTILE_POINTS.map((point) => Number(table[String(point)] ?? Number.NaN));
    for (let index = 1; index < ordered.length; index += 1) {
      if (Number.isFinite(ordered[index]) && Number.isFinite(ordered[index - 1]) && (ordered[index] as number) < (ordered[index - 1] as number)) {
        issues.push("the quantiles must not decrease: a distribution whose 90th point is below its 10th is not a distribution");
        break;
      }
    }
  }
  if (typeof c.published_at !== "string" || !ISO_DATETIME.test(c.published_at)) {
    issues.push("published_at must be an RFC 3339 timestamp with an offset");
  }
  for (const key of Object.keys(c)) {
    if (!ALLOWED_MEMBERS.has(key)) issues.push(`${key} is not a member of a network parameters object`);
  }
  return issues;
}

/** Read a parameters object out of a compact JWS without verifying it. */
export function decodeNetworkParameters(jws: string): { claim: NetworkParametersClaim; header: Record<string, unknown> } {
  if (typeof jws !== "string") throw new PassportError("network parameters must be a compact JWS");
  let header: Record<string, unknown>;
  let claim: unknown;
  try {
    header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    claim = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("the network parameters are not a compact JWS");
  }
  const issues = validateNetworkParameters(claim);
  if (issues.length > 0) throw new PassportError("the network parameters are malformed", issues);
  return { claim: claim as NetworkParametersClaim, header };
}

export interface IssueNetworkParametersOptions {
  network: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  name: string;
  mu: string;
  sigma: string;
  n: number;
  quantiles: Record<string, string>;
  now: Date;
}

/** Publish a network's parameters, the way a network does. */
export async function issueNetworkParameters(options: IssueNetworkParametersOptions): Promise<string> {
  const claim: NetworkParametersClaim = {
    iss: options.network.did,
    network: options.name,
    formula: PORTING_FORMULA,
    family: "empirical",
    mu: options.mu,
    sigma: options.sigma,
    n: options.n,
    quantiles: options.quantiles,
    published_at: options.now.toISOString(),
  };
  const issues = validateNetworkParameters(claim);
  if (issues.length > 0) throw new PassportError("the network parameters cannot be published", issues);
  return await new CompactSign(new TextEncoder().encode(canonicalize(claim)))
    .setProtectedHeader({ alg: "EdDSA", typ: NETWORK_PARAMETERS_TYP, kid: options.network.keyId })
    .sign(options.network.privateKeyJwk);
}

/**
 * The rank a score stands at in a network, as a fraction from 0 to 1.
 *
 * Read off the published quantiles by linear interpolation, clamped at the ends: below the 10th point
 * the rank is the 10th point's, and above the 90th it is the 90th's, because the parameters say nothing
 * about the tails and a verifier that invented them would be publishing a distribution nobody signed.
 */
export function rankIn(score: number, parameters: NetworkParametersClaim): number {
  const points = QUANTILE_POINTS.map((point) => ({ point: point / 100, value: Number(parameters.quantiles[String(point)]) }));
  if (score <= (points[0]?.value ?? 0)) return points[0]?.point ?? 0;
  const last = points[points.length - 1];
  if (last && score >= last.value) return last.point;
  for (let index = 1; index < points.length; index += 1) {
    const lower = points[index - 1];
    const upper = points[index];
    if (lower && upper && score <= upper.value) {
      const span = upper.value - lower.value;
      const within = span === 0 ? 0 : (score - lower.value) / span;
      return lower.point + within * (upper.point - lower.point);
    }
  }
  return last?.point ?? 0;
}

/** The score at a rank in a network: the inverse of `rankIn`. */
export function scoreAtRank(rank: number, parameters: NetworkParametersClaim): number {
  const points = QUANTILE_POINTS.map((point) => ({ point: point / 100, value: Number(parameters.quantiles[String(point)]) }));
  const first = points[0];
  if (first && rank <= first.point) return first.value;
  const last = points[points.length - 1];
  if (last && rank >= last.point) return last.value;
  for (let index = 1; index < points.length; index += 1) {
    const lower = points[index - 1];
    const upper = points[index];
    if (lower && upper && rank <= upper.point) {
      const span = upper.point - lower.point;
      const within = span === 0 ? 0 : (rank - lower.point) / span;
      return lower.value + within * (upper.value - lower.value);
    }
  }
  return last?.value ?? 0;
}

export interface PortScoreOptions {
  score: number;
  from: NetworkParametersClaim;
  to: NetworkParametersClaim;
  /** The paper's condition factor: 1.00, 0.85 or 0.70. */
  gamma: string;
}

export interface PortedScore {
  formula: string;
  score: string;
  rank_in_source: string;
  gamma: string;
  from_network: string;
  to_network: string;
}

/**
 * Port a score from one network's distribution to another's.
 *
 * The number is rounded to two decimals at the end, once, so two verifiers holding the same parameters
 * get the same digits.
 */
export function portScore(options: PortScoreOptions): PortedScore {
  if (!(PORTING_GAMMAS as readonly string[]).includes(options.gamma)) {
    throw new PassportError("the score cannot be ported", [
      `gamma must be one of ${PORTING_GAMMAS.join(", ")}: the papers name three conditions, and another factor is another formula`,
    ]);
  }
  if (options.from.formula !== PORTING_FORMULA || options.to.formula !== PORTING_FORMULA) {
    throw new PassportError("the score cannot be ported", ["both networks must publish parameters for this formula"]);
  }
  const rank = rankIn(options.score, options.from);
  const carried = rank * Number(options.gamma);
  const ported = scoreAtRank(carried, options.to);
  return {
    formula: PORTING_FORMULA,
    score: ported.toFixed(2),
    rank_in_source: rank.toFixed(4),
    gamma: options.gamma,
    from_network: options.from.network,
    to_network: options.to.network,
  };
}

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface PortingVerdict {
  /** `ported` when a verifier could recompute it, `claim` when it could not, `fail` when something was wrong. */
  status: "ported" | "claim" | "fail";
  ported: PortedScore | null;
  checks: CheckResult[];
  errors: string[];
}

export interface VerifyPortingOptions {
  /** The score as somebody states it, and the ported value they claim. */
  score: number;
  claimed: string;
  gamma: string;
  /** The parameters objects as compact JWSs, when the verifier holds them. */
  fromParameters?: string | null;
  toParameters?: string | null;
  /** Cards for the networks that published them, by DID. */
  networkCards?: Record<string, string>;
  now?: Date;
}

/**
 * Check a ported score by recomputing it from the two networks' published parameters.
 *
 * The rule §12.9 sets applies here unchanged: a verifier that cannot recompute a number does not accept
 * it. When either network's parameters are missing, the verdict is `claim` - the score is reported as
 * somebody's claim and not as a calibration - and it says which side is missing.
 */
export async function verifyPorting(options: VerifyPortingOptions): Promise<PortingVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict: PortingVerdict = { status: "claim", ported: null, checks, errors };

  const read = async (jws: string | null | undefined, side: "source" | "destination"): Promise<NetworkParametersClaim | null> => {
    if (jws === undefined || jws === null) {
      checks.push({
        id: "porting-parameters",
        status: "skipped",
        detail: `no parameters for the ${side} network: the score stays a claim by whoever ported it`,
      });
      return null;
    }
    let decoded: ReturnType<typeof decodeNetworkParameters>;
    try {
      decoded = decodeNetworkParameters(jws);
    } catch (error) {
      checks.push({ id: "porting-parameters", status: "fail", detail: `${side}: ${error instanceof Error ? error.message : "?"}` });
      errors.push(`porting-parameters: ${side}`);
      return null;
    }
    const card = (options.networkCards ?? {})[decoded.claim.iss];
    if (card === undefined) {
      checks.push({
        id: "porting-parameters",
        status: "fail",
        detail: `${decoded.claim.iss} published the ${side} parameters, and this verifier holds no card for it`,
      });
      errors.push(`porting-parameters: ${side} publisher unknown`);
      return null;
    }
    let parsed: { did: string; fragment: string };
    try {
      parsed = parseKeyId(typeof decoded.header.kid === "string" ? decoded.header.kid : "");
    } catch {
      checks.push({ id: "porting-parameters", status: "fail", detail: `${side}: the kid is unreadable` });
      errors.push(`porting-parameters: ${side} kid`);
      return null;
    }
    const payload = cardPayload(card);
    const key = payload === null ? null : findKey(payload, parsed.fragment, { at: new Date(decoded.claim.published_at) });
    if (!key) {
      checks.push({ id: "porting-parameters", status: "fail", detail: `${side}: the signing key is not one the publisher held then` });
      errors.push(`porting-parameters: ${side} key`);
      return null;
    }
    try {
      await compactVerify(jws, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    } catch {
      checks.push({ id: "porting-parameters", status: "fail", detail: `${side}: the parameters do not verify against the publisher's key` });
      errors.push(`porting-parameters: ${side} signature`);
      return null;
    }
    checks.push({ id: "porting-parameters", status: "pass", detail: `${side}: ${decoded.claim.network} (${decoded.claim.iss}), published ${decoded.claim.published_at}` });
    return decoded.claim;
  };

  const from = await read(options.fromParameters, "source");
  const to = await read(options.toParameters, "destination");
  if (errors.length > 0) {
    verdict.status = "fail";
    return verdict;
  }
  if (from === null || to === null) {
    verdict.status = "claim";
    return verdict;
  }
  let ported: PortedScore;
  try {
    ported = portScore({ score: options.score, from, to, gamma: options.gamma });
  } catch (error) {
    verdict.status = "fail";
    errors.push(error instanceof Error ? error.message : "the score could not be ported");
    checks.push({ id: "porting", status: "fail", detail: errors[errors.length - 1] ?? "" });
    return verdict;
  }
  verdict.ported = ported;
  if (ported.score !== options.claimed) {
    verdict.status = "fail";
    checks.push({
      id: "porting",
      status: "fail",
      detail: `the ported score is stated as ${options.claimed}, and the two distributions give ${ported.score}`,
    });
    errors.push(`porting: stated ${options.claimed}, recomputed ${ported.score}`);
    return verdict;
  }
  checks.push({
    id: "porting",
    status: "pass",
    detail: `${options.score} in ${from.network} is rank ${ported.rank_in_source}, carried at gamma ${options.gamma} into ${to.network} as ${ported.score}`,
  });
  verdict.status = "ported";
  return verdict;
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
