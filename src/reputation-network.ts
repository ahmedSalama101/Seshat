// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A second reputation network, and the rule that keeps it a second one.
 *
 * `reputation.ts` computes a score a verifier can recompute from the signed objects it holds. That is
 * one network: whoever attested those objects. A market where only one network's number exists is a
 * market where the number is the market, so this is the other kind of reputation - a statement signed
 * by a network about a subject, which a verifier checks against that network's key and not against its
 * own recomputation.
 *
 * The rule that makes it worth having is that the two are not interchangeable. A score from one
 * network is not a score from another, and a comparison that averaged them would hide exactly the
 * thing a reader needs to see: that two independent networks disagree about the same agent. So:
 *
 * - a statement names its network, and `requireSameNetwork` refuses to treat one network's number as
 *   another's;
 * - `compareNetworks` reports both numbers and the gap, and refuses to combine them into one number
 *   without an explicit policy - an average of two disagreeing numbers is a third number nobody
 *   published;
 * - a comparison is only a comparison when the scale and the window match, because two numbers on
 *   different scales or about different periods are two facts, not one disagreement.
 */

import { createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { issuerBinding } from "./signer-binding.js";

export const SCORE_STATEMENT_TYP = "seshat-reputation-statement+jwt";

export interface ScoreStatementClaims {
  /** The network that computed and stands behind the number. */
  iss: string;
  /** The agent the number is about. */
  subject: string;
  /** The score, as a decimal string, so no float stands between the number and its reader. */
  score: string;
  /** What the number is on: `1` for a 0..1 scale, `100` for a percentage, and so on. */
  scale: string;
  /** How many attestations went into it. */
  evidence_count: number;
  /** The period the attestations cover, so two numbers can be told apart by their window. */
  window: { from: string; to: string };
  /** The name of the formula, so a reader knows what it is looking at. */
  method: string;
  iat: string;
  jti: string;
}

export interface IssueScoreStatementOptions {
  networkDid: string;
  subjectDid: string;
  score: string;
  scale: string;
  evidenceCount: number;
  window: { from: Date; to: Date };
  method: string;
  key: { keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

function sign(claims: ScoreStatementClaims, kid: string, key: { privateKeyJwk: Record<string, unknown> }): string {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: SCORE_STATEMENT_TYP, kid })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`, "utf8"), createPrivateKey({ key: key.privateKeyJwk as never, format: "jwk" }));
  return `${header}.${payload}.${signature.toString("base64url")}`;
}

/** A network publishes its number about one subject, for one window. */
export function issueScoreStatement(options: IssueScoreStatementOptions): string {
  if (!/^-?\d+(\.\d+)?$/.test(options.score)) throw new Error("a score is a decimal string, not a number that passed through a float");
  if (!/^\d+$/.test(options.scale) || options.scale === "0") throw new Error("a scale is a positive whole number as a string");
  if (!Number.isInteger(options.evidenceCount) || options.evidenceCount < 0) throw new Error("an evidence count is a whole number, and cannot be negative");
  if (options.window.from.getTime() > options.window.to.getTime()) throw new Error("a window starts before it ends");
  if (typeof options.method !== "string" || options.method.trim() === "") throw new Error("a statement names the formula that produced the number");
  const claims: ScoreStatementClaims = {
    iss: options.networkDid,
    subject: options.subjectDid,
    score: options.score,
    scale: options.scale,
    evidence_count: options.evidenceCount,
    window: { from: options.window.from.toISOString(), to: options.window.to.toISOString() },
    method: options.method,
    iat: options.now.toISOString(),
    jti: randomUUID(),
  };
  return sign(claims, `${options.networkDid}#${options.key.keyId}`, options.key);
}

export interface VerifyScoreStatementOptions {
  resolveKey: (kid: string) => Record<string, unknown> | null;
  /** The subject being asked about. A statement about another agent is not an answer. */
  subjectDid?: string;
  /** The network the caller is asking. */
  networkDid?: string;
}

export interface ScoreVerdict {
  valid: boolean;
  claims: ScoreStatementClaims | null;
  errors: string[];
}

export function verifyScoreStatement(compact: string, options: VerifyScoreStatementOptions): ScoreVerdict {
  const errors: string[] = [];
  const parts = compact.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, errors: ["a score statement is a compact JWS with three parts"] };
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let claims: ScoreStatementClaims;
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as ScoreStatementClaims;
  } catch {
    return { valid: false, claims: null, errors: ["a score statement's header or payload is not JSON"] };
  }
  if (header.typ !== SCORE_STATEMENT_TYP) errors.push(`the object is typed ${JSON.stringify(header.typ)} rather than ${SCORE_STATEMENT_TYP}`);
  if (header.alg !== "EdDSA") errors.push(`the statement is signed with ${JSON.stringify(header.alg)} rather than EdDSA`);
  const key = typeof header.kid === "string" ? options.resolveKey(header.kid) : null;
  const unbound = issuerBinding(header.kid, (claims as { iss?: unknown }).iss);
  if (unbound !== null) errors.push(unbound);
  if (key === null) {
    errors.push(`no key is held for ${JSON.stringify(header.kid)}`);
  } else {
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), createPublicKey({ key: key as never, format: "jwk" }), Buffer.from(parts[2] as string, "base64url"));
    } catch (error) {
      errors.push(`the statement could not be checked: ${(error as Error).message}`);
    }
    if (!verified) errors.push("the statement's signature does not verify");
  }
  if (!/^-?\d+(\.\d+)?$/.test(claims.score ?? "")) errors.push("the score is not a decimal string");
  if (options.subjectDid !== undefined && claims.subject !== options.subjectDid) {
    errors.push(`the statement is about ${claims.subject}, not ${options.subjectDid}`);
  }
  if (options.networkDid !== undefined && claims.iss !== options.networkDid) {
    errors.push(`the statement was issued by ${claims.iss}, not ${options.networkDid}`);
  }
  return { valid: errors.length === 0, claims, errors };
}

/** Refuse to treat one network's number as another's. */
export function requireSameNetwork(a: ScoreStatementClaims, b: ScoreStatementClaims): void {
  if (a.iss !== b.iss) {
    throw new Error(`${a.iss} and ${b.iss} are different reputation networks; their numbers are not each other's`);
  }
}

export interface NetworkComparison {
  /** Each network's number, with the network it came from. */
  statements: Array<{ network: string; score: string; scale: string; evidence_count: number }>;
  /** The gap between the two, when they are comparable. */
  gap: string | null;
  /** Whether the two can be compared at all, and why not when they cannot. */
  comparable: boolean;
  problems: string[];
}

/**
 * Put two networks' numbers side by side.
 *
 * The result is two numbers and their gap. It is deliberately not one number: an average of two
 * disagreeing scores is a third score nobody published, and the disagreement is the fact a reader
 * needs.
 */
export function compareNetworks(first: ScoreStatementClaims, second: ScoreStatementClaims): NetworkComparison {
  const problems: string[] = [];
  if (first.iss === second.iss) problems.push("both statements come from the same network, so there is nothing to compare");
  if (first.subject !== second.subject) problems.push(`the statements are about different agents: ${first.subject} and ${second.subject}`);
  if (first.scale !== second.scale) problems.push(`the scales differ: ${first.scale} and ${second.scale}`);
  if (first.window.from !== second.window.from || first.window.to !== second.window.to) {
    problems.push(`the windows differ: ${first.window.from}..${first.window.to} and ${second.window.from}..${second.window.to}`);
  }
  const comparable = problems.length === 0;
  let gap: string | null = null;
  if (comparable) {
    // Exact decimal arithmetic on the strings: a difference of reputation numbers is not a float.
    //
    // The working scale is six places, or more when a value carries more: fixing it at six multiplied a
    // seven-decimal value by ten instead of dividing it, so the gap was overstated by an order of
    // magnitude in exactly the case someone would use a finer score for.
    const placesOf = (value: string): number => (value.includes(".") ? (value.split(".")[1] as string).length : 0);
    const places = Math.max(6, placesOf(first.score), placesOf(second.score));
    const asScaled = (value: string): bigint => {
      const negative = value.startsWith("-");
      const digits = (negative ? value.slice(1) : value).replace(".", "");
      const magnitude = BigInt(digits) * 10n ** BigInt(places - placesOf(value));
      return negative ? -magnitude : magnitude;
    };
    const difference = asScaled(first.score) - asScaled(second.score);
    const negative = difference < 0n;
    const magnitude = negative ? -difference : difference;
    const unit = 10n ** BigInt(places);
    const whole = magnitude / unit;
    const fraction = (magnitude % unit).toString().padStart(places, "0").replace(/0+$/, "");
    gap = `${negative ? "-" : ""}${whole}${fraction === "" ? "" : `.${fraction}`}`;
  }
  return {
    statements: [first, second].map((statement) => ({
      network: statement.iss,
      score: statement.score,
      scale: statement.scale,
      evidence_count: statement.evidence_count,
    })),
    gap,
    comparable,
    problems,
  };
}

/**
 * The digest a comparison is filed under, for a record or a dispute to point at.
 *
 * It is a sha3-256 digest of the canonical bytes, not the bytes themselves: the name says hash, a record
 * that quotes it has to be quotable in a fixed width, and a caller comparing two of these compares
 * digests rather than re-reading two documents.
 */
export function comparisonHash(comparison: NetworkComparison): string {
  return sha3_256Hex(canonicalize(comparison));
}
