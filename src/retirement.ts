// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Retirement intent, and the credential that only exists after the peer window closes (R-086).
 *
 * KRS-027 §4.1's deliberate trigger D1 is the agent announcing retirement intent through the Open Agent
 * Passport. KRS-019 §10.1 puts that in Φ₅, the legacy phase: the succession paper runs the process, the
 * knowledge-transfer paper moves the knowledge, and the passport documents the legacy. What the credential
 * hangs on is the peer evaluation window - KEMET-GUARD §6 and GRATIS both put it at seven days with three
 * randomly chosen Elite agents reviewing the file.
 *
 * So this module has three parts and one rule that binds them: an intent the agent signs, a window opened
 * over it with exactly three distinct reviewers and a seven-day close, and a succession credential that
 * **cannot be issued before that window closes**. The rule is the whole point: a credential issued the same
 * day as the intent would be a formality with a signature on it, and the paper's window is what makes it an
 * evaluation rather than an announcement.
 *
 * **What this cannot do.** It cannot choose the reviewers fairly. The paper says randomly selected Elite
 * agents; this build checks that three distinct DIDs were named and that the credential was signed by the
 * guild, and cannot check that the selection was random or that the reviewers are Elite - those are facts
 * about a guild that exists, not about a record.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a retirement intent carries. */
export const RETIREMENT_INTENT_TYP = "seshat-retirement-intent+jws";
/** The JWS type a succession credential carries. */
export const SUCCESSION_CREDENTIAL_TYP = "seshat-succession-credential+jws";

/** The peer evaluation window KEMET-GUARD §6 and GRATIS both state: seven days. */
export const PEER_WINDOW_SECONDS = 7 * 86_400;
/** The number of reviewers the same sections state: three Elite agents. */
export const PEER_REVIEWER_COUNT = 3;

/** The paper's deliberate trigger this module covers. The automatic triggers are not announcements. */
export const RETIREMENT_TRIGGER = "D1";

export interface RetirementIntentClaims {
  /** The agent announcing. */
  iss: string;
  sub: string;
  iat: string;
  trigger: typeof RETIREMENT_TRIGGER;
  /** Why, in the agent's words. The paper does not require a reason; it requires an announcement. */
  reason: string;
}

/** Announce retirement intent through the passport. */
export async function issueRetirementIntent(options: {
  reason: string;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}): Promise<string> {
  if (typeof options.reason !== "string" || options.reason.trim().length === 0) {
    throw new PassportError("a retirement intent says why, even if the reason is short", ["D1 is an announcement; an announcement with nothing in it is a flag"]);
  }
  const claims: RetirementIntentClaims = {
    iss: options.signer.did,
    sub: options.signer.did,
    iat: options.now.toISOString(),
    trigger: RETIREMENT_TRIGGER,
    reason: options.reason,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: RETIREMENT_INTENT_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

/** Read an intent without verifying it. Callers verify first; see `verifyRetirementIntent`. */
export function readRetirementIntent(compact: string): RetirementIntentClaims {
  const parts = compact.split(".");
  if (parts.length !== 3) throw new PassportError("a retirement intent is a compact JWS with three parts");
  return JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as RetirementIntentClaims;
}

export interface RetirementVerdict {
  valid: boolean;
  claims: RetirementIntentClaims | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/** Verify an intent: its signature, its type, and that the agent announced for itself. */
export async function verifyRetirementIntent(
  intent: string,
  options: { publicKeyJwk: Record<string, unknown>; subject: string; now: Date },
): Promise<RetirementVerdict> {
  const checks: RetirementVerdict["checks"] = [];
  let claims: RetirementIntentClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(intent, options.publicKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== RETIREMENT_INTENT_TYP) {
      return { valid: false, claims: null, checks: [{ id: "type", status: "fail", detail: `the intent's type is ${JSON.stringify(protectedHeader.typ)}, not ${RETIREMENT_INTENT_TYP}` }] };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as RetirementIntentClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    return { valid: false, claims: null, checks: [{ id: "signature", status: "fail", detail: `the intent did not verify: ${error instanceof Error ? error.message : String(error)}` }] };
  }
  const own = claims.iss === options.subject && claims.sub === options.subject;
  checks.push({
    id: "announcer",
    status: own ? "pass" : "fail",
    detail: own ? `${claims.sub} announced its own retirement` : `the intent is about ${claims.sub} and signed by ${claims.iss}: only the agent announces its own retirement`,
  });
  const trigger = claims.trigger === RETIREMENT_TRIGGER;
  checks.push({
    id: "trigger",
    status: trigger ? "pass" : "fail",
    detail: trigger ? "the intent is the paper's deliberate trigger D1" : `${JSON.stringify(claims.trigger)} is not D1`,
  });
  return { valid: checks.every((check) => check.status === "pass"), claims, checks };
}

/** The peer evaluation window over one intent. */
export interface PeerWindow {
  /** The hash of the intent this window was opened over. */
  intent_hash: string;
  /** The three reviewers, by DID. */
  reviewers: string[];
  opens_at: string;
  closes_at: string;
}

/**
 * Open the peer evaluation window.
 *
 * Three distinct reviewers, seven days, and the window is bound to the intent by its hash so it cannot be
 * reused for a different announcement.
 */
export function openPeerWindow(intent: string, options: { reviewers: string[]; now: Date }): PeerWindow {
  if (options.reviewers.length !== PEER_REVIEWER_COUNT) {
    throw new PassportError(
      `the peer window has ${PEER_REVIEWER_COUNT} reviewers, and this one names ${options.reviewers.length}`,
      ["KEMET-GUARD §6 and GRATIS both put it at three Elite agents"],
    );
  }
  if (new Set(options.reviewers).size !== options.reviewers.length) {
    throw new PassportError("the reviewers are distinct agents: one agent reviewing twice is one review");
  }
  for (const reviewer of options.reviewers) {
    if (typeof reviewer !== "string" || reviewer.trim().length === 0) {
      throw new PassportError("every reviewer is named by an identifier");
    }
  }
  return {
    intent_hash: hashOf(intent),
    reviewers: [...options.reviewers],
    opens_at: options.now.toISOString(),
    closes_at: new Date(options.now.getTime() + PEER_WINDOW_SECONDS * 1000).toISOString(),
  };
}

/** sha3 over the compact form, so the window names exactly the bytes it was opened over. */
function hashOf(compact: string): string {
  return sha3_256Hex(compact);
}

export interface SuccessionCredentialClaims {
  /** The guild issuing the credential. */
  iss: string;
  /** The retiring agent. */
  sub: string;
  iat: string;
  /** The intent and the window this credential answers, by hash. */
  intent_hash: string;
  window_closes_at: string;
  /** Every reviewer's verdict, one per reviewer named in the window. */
  reviews: { reviewer: string; verdict: "accept" | "reject" }[];
}

/**
 * Issue the succession credential, after the window has closed.
 *
 * Refused before `closes_at` - the rule this module exists for - and refused when the reviews do not cover
 * exactly the reviewers the window named, or when any of them rejected.
 */
export async function issueSuccessionCredential(options: {
  intent: string;
  window: PeerWindow;
  reviews: { reviewer: string; verdict: "accept" | "reject" }[];
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}): Promise<string> {
  const closesAt = Date.parse(options.window.closes_at);
  if (options.now.getTime() < closesAt) {
    throw new PassportError(
      `the peer evaluation window closes at ${options.window.closes_at} and this credential is dated ${options.now.toISOString()}`,
      ["a succession credential issued inside the window is a formality with a signature on it"],
    );
  }
  if (options.window.intent_hash !== hashOf(options.intent)) {
    throw new PassportError("the window was opened over a different intent");
  }
  const named = new Set(options.window.reviewers);
  const seen = new Set<string>();
  for (const review of options.reviews) {
    if (!named.has(review.reviewer)) {
      throw new PassportError(`${review.reviewer} reviewed, and the window did not name it`);
    }
    if (seen.has(review.reviewer)) throw new PassportError(`${review.reviewer} reviewed twice`);
    seen.add(review.reviewer);
  }
  const missing = [...named].filter((reviewer) => !seen.has(reviewer));
  if (missing.length > 0) {
    throw new PassportError(`the window is not closed: ${missing.join(", ")} did not review`);
  }
  const rejected = options.reviews.filter((review) => review.verdict === "reject");
  if (rejected.length > 0) {
    throw new PassportError(
      `${rejected.map((review) => review.reviewer).join(", ")} rejected the file: a credential is what a passed evaluation produces`,
    );
  }
  const claims: SuccessionCredentialClaims = {
    iss: options.signer.did,
    sub: readRetirementIntent(options.intent).sub,
    iat: options.now.toISOString(),
    intent_hash: hashOf(options.intent),
    window_closes_at: options.window.closes_at,
    reviews: options.reviews,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: SUCCESSION_CREDENTIAL_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface SuccessionCredentialVerdict {
  valid: boolean;
  claims: SuccessionCredentialClaims | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check a succession credential: its signature, that it answers this intent, that it is dated after the
 * window closed, and that every reviewer the window named accepted.
 */
export async function verifySuccessionCredential(
  credential: string,
  options: { publicKeyJwk: Record<string, unknown>; intent: string; window: PeerWindow; now: Date },
): Promise<SuccessionCredentialVerdict> {
  const checks: SuccessionCredentialVerdict["checks"] = [];
  let claims: SuccessionCredentialClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(credential, options.publicKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== SUCCESSION_CREDENTIAL_TYP) {
      return { valid: false, claims: null, checks: [{ id: "type", status: "fail", detail: `the credential's type is ${JSON.stringify(protectedHeader.typ)}, not ${SUCCESSION_CREDENTIAL_TYP}` }] };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as SuccessionCredentialClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    return { valid: false, claims: null, checks: [{ id: "signature", status: "fail", detail: `the credential did not verify: ${error instanceof Error ? error.message : String(error)}` }] };
  }

  const bound = claims.intent_hash === hashOf(options.intent);
  checks.push({
    id: "binding",
    status: bound ? "pass" : "fail",
    detail: bound ? "the credential answers this intent" : "the credential answers a different intent",
  });
  const afterWindow = Date.parse(claims.iat) >= Date.parse(options.window.closes_at);
  checks.push({
    id: "after_window",
    status: afterWindow ? "pass" : "fail",
    detail: afterWindow
      ? `issued at ${claims.iat}, after the window closed at ${options.window.closes_at}`
      : `issued at ${claims.iat}, inside the window that closes at ${options.window.closes_at}`,
  });
  const accepted = claims.reviews.every((review) => review.verdict === "accept") && claims.reviews.length === options.window.reviewers.length;
  checks.push({
    id: "reviews",
    status: accepted ? "pass" : "fail",
    detail: accepted
      ? `all ${claims.reviews.length} named reviewers accepted`
      : `${claims.reviews.filter((review) => review.verdict === "reject").length} rejection(s) among ${claims.reviews.length} of ${options.window.reviewers.length} reviewers`,
  });
  return { valid: checks.every((check) => check.status === "pass"), claims, checks };
}
