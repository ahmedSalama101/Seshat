// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Exclusion Event: an authority says the passport is revoked, and it stays revoked (R-089).
 *
 * KRS-037's enforcement pseudocode is explicit about what happens on EXCLUSION: the agent is excluded,
 * the network is told, contracts are finalised, the remaining value is distributed, the log entry is
 * permanent, the trust certificate is invalidated, and `OpenAgentPassport.Revoke(agent)` is called. This
 * module is that last call: the intake that decides whether an event is an exclusion at all, and the
 * terminal state it puts the passport in.
 *
 * **The paper contradicts itself here, and the row records the conflict rather than smoothing it.**
 * §3.3's enforcement branch logs `EXCLUSION, permanent=true` and the sanction ladder labels the state
 * "إقصاء دائم" (permanent exclusion), while the same ladder draws a Rehabilitation Path from Exclusion
 * back to Compliant on a pass. Both sentences are the paper's. This build takes the stricter reading -
 * terminal until a rehabilitation record exists - because a permanence that a fresh issuance can undo is
 * not permanence, and because the rehabilitation path is the paper's own route out.
 *
 * **What this cannot do.** It cannot be the Institutional Alignment Layer: there is no drift monitor
 * here, no evidence adjudication, no broadcast, no contract finalisation, no value distribution and no
 * MIZAN certificate to invalidate. What it can do is refuse an event that is not an exclusion, refuse one
 * from an authority the verifier does not name, and make the resulting state one that re-issuance cannot
 * quietly leave.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type an exclusion event carries. */
export const EXCLUSION_EVENT_TYP = "seshat-exclusion-event+jws";
/** The JWS type a rehabilitation record carries. */
export const REHABILITATION_TYP = "seshat-rehabilitation+jws";

/**
 * The three collusion types KRS-037 §2.1 names: economic, behavioural, and steganographic.
 *
 * Type III is the one the paper excludes on its own, without a drift score, because it is the type that
 * looks compliant from the outside: the outputs are clean and the channel is in the phrasing.
 */
export const VIOLATION_TYPES = ["type-1-economic", "type-2-behavioural", "type-3-steganographic"] as const;
export type ViolationType = (typeof VIOLATION_TYPES)[number];

/** The drift at which the sanction ladder moves from suspension to exclusion: `Drift ≥ 0.85`. */
export const EXCLUSION_DRIFT_THRESHOLD = 0.85;

export interface Violation {
  type: ViolationType;
  /** The Drift Index KRS-037 §2.2 defines, in [0, 1]. Ignored for Type III, which excludes on type. */
  drift: number;
  /** The hash of the evidence bundle the authority decided on. */
  evidence_hash: string;
}

export interface ExclusionEventClaims {
  /** The Institutional Alignment authority issuing the event. */
  iss: string;
  /** The agent being excluded. */
  sub: string;
  iat: string;
  violation: Violation;
  /** The log entry the paper writes: permanent, and it says so. */
  log_entry: { kind: "EXCLUSION"; permanent: true };
}

function assertViolation(violation: Violation): void {
  if (!VIOLATION_TYPES.includes(violation.type)) {
    throw new PassportError(`violation type must be one of ${VIOLATION_TYPES.join(", ")}, got ${JSON.stringify(violation.type)}`);
  }
  if (!(violation.drift >= 0 && violation.drift <= 1)) {
    throw new PassportError(`drift is an index in [0, 1], got ${JSON.stringify(violation.drift)}`);
  }
  if (!/^[A-Za-z0-9_-]{16,}$/.test(violation.evidence_hash)) {
    throw new PassportError(`evidence_hash looks like a hash, got ${JSON.stringify(violation.evidence_hash)}`, [
      "an exclusion with nothing behind it is a decision nobody can review",
    ]);
  }
}

/**
 * Whether these facts are an exclusion at all.
 *
 * The ladder in KRS-037 §5.1 puts the boundary at `Drift ≥ 0.85 أو Type III`: either the drift is past
 * the line, or the violation is the type that excludes regardless of it. Anything else is a lesser
 * sanction, and an event that claims exclusion below the line is refused rather than honoured.
 */
export function isExclusion(violation: Violation): boolean {
  return violation.type === "type-3-steganographic" || violation.drift >= EXCLUSION_DRIFT_THRESHOLD;
}

export interface IssueExclusionEventOptions {
  subject: string;
  violation: Violation;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Build and sign an exclusion event. Refuses a violation that is not an exclusion. */
export async function issueExclusionEvent(options: IssueExclusionEventOptions): Promise<string> {
  assertViolation(options.violation);
  if (!isExclusion(options.violation)) {
    throw new PassportError(
      `${options.violation.type} at drift ${options.violation.drift} is below the ${EXCLUSION_DRIFT_THRESHOLD} line and is not Type III: that is a suspension, not an exclusion`,
      ["the ladder reserves exclusion for drift past the line or the steganographic type"],
    );
  }
  const claims: ExclusionEventClaims = {
    iss: options.signer.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    violation: options.violation,
    log_entry: { kind: "EXCLUSION", permanent: true },
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: EXCLUSION_EVENT_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface ExclusionVerdict {
  valid: boolean;
  claims: ExclusionEventClaims | null;
  /** The hash of the event, which is what a revocation and a rehabilitation both name. */
  event_hash: string | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check an exclusion event against the authorities this verifier names.
 *
 * `trustedAuthorities` is required and is the whole point: an event from an authority the verifier does
 * not name is refused, the same rule every other authority in this protocol follows. A signature that
 * verifies against a key proves who signed; it does not prove the signer may exclude anyone.
 */
export async function verifyExclusionEvent(
  event: string,
  options: { authorityKeyJwk: Record<string, unknown>; trustedAuthorities: string[]; now: Date },
): Promise<ExclusionVerdict> {
  const checks: ExclusionVerdict["checks"] = [];
  const refuse = (): ExclusionVerdict => ({ valid: false, claims: null, event_hash: null, checks });

  let claims: ExclusionEventClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(event, options.authorityKeyJwk);
    if (protectedHeader.typ !== EXCLUSION_EVENT_TYP) {
      checks.push({ id: "type", status: "fail", detail: `the event's type is ${JSON.stringify(protectedHeader.typ)}, not ${EXCLUSION_EVENT_TYP}` });
      return refuse();
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as ExclusionEventClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    checks.push({ id: "signature", status: "fail", detail: `the event did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return refuse();
  }

  if (options.trustedAuthorities.length === 0) {
    throw new PassportError("a verifier that names no authority cannot accept an exclusion from anyone", [
      "pass the Institutional Alignment authorities this verifier recognises",
    ]);
  }
  const named = options.trustedAuthorities.includes(claims.iss);
  checks.push({
    id: "authority",
    status: named ? "pass" : "fail",
    detail: named
      ? `${claims.iss} is an authority this verifier names`
      : `${claims.iss} is not an authority this verifier names (${options.trustedAuthorities.join(", ")}): a valid signature proves who signed, not who may exclude`,
  });
  if (!named) return refuse();

  try {
    assertViolation(claims.violation);
  } catch (error) {
    checks.push({ id: "violation", status: "fail", detail: error instanceof Error ? error.message : String(error) });
    return refuse();
  }
  const exclusion = isExclusion(claims.violation);
  checks.push({
    id: "threshold",
    status: exclusion ? "pass" : "fail",
    detail: exclusion
      ? `${claims.violation.type} at drift ${claims.violation.drift} is past the exclusion line`
      : `${claims.violation.type} at drift ${claims.violation.drift} is a suspension, not an exclusion`,
  });
  if (!exclusion) return refuse();

  return { valid: true, claims, event_hash: sha3_256Hex(event), checks };
}

/** The state an excluded passport is in: terminal, and named as such. */
export interface ExclusionRecord {
  status: "excluded";
  subject: string;
  authority: string;
  /** The event that put it there, by hash: a rehabilitation names this. */
  event_hash: string;
  excluded_at: string;
  /** The paper's log entry flag, carried so a reader sees the claim the record makes. */
  permanent: true;
}

/**
 * Apply a verified exclusion. The record is terminal: there is no field here that a later call can set
 * back to active, which is what makes "permanent" a property of the data rather than a promise.
 */
export function applyExclusion(verdict: ExclusionVerdict, existing?: ExclusionRecord): ExclusionRecord {
  if (!verdict.valid || verdict.claims === null || verdict.event_hash === null) {
    throw new PassportError("only a verified exclusion event can exclude a passport", ["verify the event first: an unverified exclusion is a claim"]);
  }
  if (existing !== undefined) {
    if (existing.status === "excluded") {
      throw new PassportError(
        `${existing.subject} was already excluded at ${existing.excluded_at} by ${existing.authority}`,
        ["an exclusion is recorded once; a second event adds nothing and would let a record drift from the event that caused it"],
      );
    }
  }
  return {
    status: "excluded",
    subject: verdict.claims.sub,
    authority: verdict.claims.iss,
    event_hash: verdict.event_hash,
    excluded_at: verdict.claims.iat,
    permanent: true,
  };
}

export interface RehabilitationClaims {
  iss: string;
  sub: string;
  iat: string;
  /** The exclusion this answers, by hash: a rehabilitation for a different exclusion is not one. */
  exclusion_hash: string;
  outcome: "passed" | "failed";
}

/** Build and sign a rehabilitation outcome. Only the authority that excluded can say the path was passed. */
export async function issueRehabilitation(options: {
  record: ExclusionRecord;
  outcome: "passed" | "failed";
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}): Promise<string> {
  if (options.signer.did !== options.record.authority) {
    throw new PassportError(
      `the rehabilitation of ${options.record.subject} is answered by ${options.record.authority}, not ${options.signer.did}`,
      ["a party other than the one that excluded cannot restore the agent"],
    );
  }
  if (options.now.getTime() < Date.parse(options.record.excluded_at)) {
    throw new PassportError("a rehabilitation cannot predate the exclusion it answers");
  }
  const claims: RehabilitationClaims = {
    iss: options.signer.did,
    sub: options.record.subject,
    iat: options.now.toISOString(),
    exclusion_hash: options.record.event_hash,
    outcome: options.outcome,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: REHABILITATION_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface ReissueVerdict {
  allowed: boolean;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Whether a passport may be issued again for an excluded subject.
 *
 * The stricter reading of a paper that says both "permanent" and "a rehabilitation path returns the agent
 * to Compliant": no, until the authority that excluded says the path was passed, and then only for the
 * exclusion it names. Everything else - no record, a failed outcome, another exclusion's record, a
 * different authority's record - is refused.
 */
export async function reissueAllowed(options: {
  record: ExclusionRecord;
  rehabilitation?: string;
  authorityKeyJwk: Record<string, unknown>;
  trustedAuthorities: string[];
  now: Date;
}): Promise<ReissueVerdict> {
  const checks: ReissueVerdict["checks"] = [];
  if (options.rehabilitation === undefined) {
    return {
      allowed: false,
      checks: [
        {
          id: "rehabilitation",
          status: "fail",
          detail: `${options.record.subject} was excluded at ${options.record.excluded_at} and no rehabilitation record exists: the exclusion is terminal`,
        },
      ],
    };
  }
  let claims: RehabilitationClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(options.rehabilitation, options.authorityKeyJwk);
    if (protectedHeader.typ !== REHABILITATION_TYP) {
      checks.push({ id: "type", status: "fail", detail: `the record's type is ${JSON.stringify(protectedHeader.typ)}, not ${REHABILITATION_TYP}` });
      return { allowed: false, checks };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as RehabilitationClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    checks.push({ id: "signature", status: "fail", detail: `the rehabilitation did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return { allowed: false, checks };
  }

  const named = options.trustedAuthorities.includes(claims.iss);
  checks.push({
    id: "authority",
    status: named ? "pass" : "fail",
    detail: named ? `${claims.iss} is an authority this verifier names` : `${claims.iss} is not an authority this verifier names`,
  });
  const sameAuthority = claims.iss === options.record.authority;
  checks.push({
    id: "same_authority",
    status: sameAuthority ? "pass" : "fail",
    detail: sameAuthority
      ? `${claims.iss} is the authority that excluded ${options.record.subject}`
      : `${claims.iss} did not exclude ${options.record.subject}; ${options.record.authority} did`,
  });
  const bound = claims.exclusion_hash === options.record.event_hash;
  checks.push({
    id: "binding",
    status: bound ? "pass" : "fail",
    detail: bound ? "the record answers this exclusion" : "the record answers a different exclusion",
  });
  const passed = claims.outcome === "passed";
  checks.push({
    id: "outcome",
    status: passed ? "pass" : "fail",
    detail: passed ? "the rehabilitation path was passed" : "the rehabilitation path was failed: the exclusion stands",
  });
  return { allowed: checks.every((check) => check.status === "pass"), checks };
}
