// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The claim library: a question a verifier asks, and a signed answer that does not disclose the layer
 * it came from (SPEC §12.19, R-044).
 *
 * The papers name a standard set of claims - `claim:tasks-gt-N`, `quality-gte-Q`, `no-P0-incident`,
 * `domain-proficiency-gte`, `collab-count-gt-N`, `active-guild-member`, `gratis-tier-gte` - and the
 * reason they exist is the reason this module exists: a verifier that wants to know whether an agent
 * has done more than a hundred tasks should not have to be shown the layer that says so. That layer
 * carries client names, rates and dates; the claim carries the answer.
 *
 * **A claim is a signed statement by the party that holds the data.** It says the predicate holds for
 * this agent, and it names a hash of the layer it was computed from. The holder presents the claim; the
 * verifier checks the issuer's signature and reads the answer. The layer itself never travels, so the
 * claim is not a different way of reading a passport - it is the only way to answer the question
 * without disclosing the evidence behind it.
 *
 * **What a verifier can hold a claim to.** Three things, and no more: the issuer is one this verifier
 * accepts; the claim is about the agent being asked about; and the claim answers the question actually
 * asked - `quality-gte-0.8` is not answered by a claim of `quality-gte-0.7`, and `tasks-gt-100` is not
 * answered by a claim of `tasks-gt-50`. A claim about another agent, or from an issuer nobody named, is
 * `unprovable` rather than satisfied.
 *
 * **How old a claim may be.** A claim carries the time it was asserted and no expiry, so the verifier
 * states a window (`maxAgeSeconds`) and a claim older than it is `unprovable`, with its date and the
 * window in the reasons. A question that states no window is refused rather than answered: otherwise the
 * oldest thing the issuer ever said answers today's question, and the verifier has accepted a date it
 * never chose. A claim dated past this verifier's clock is refused too, with a minute of skew allowed.
 *
 * **What it does not do.** It does not verify the claim is true. The basis hash ties it to the layer,
 * and a verifier that wants to check the arithmetic asks for the layer and computes; that is the
 * disclosure the claim exists to avoid, so a verifier chooses. Saying which of the two it did is the
 * whole of the honesty here: the verdict reports `satisfied`, `unprovable` or `refused`, and never
 * pretends a signed assertion is a computation.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import type { C1CoreIdentity } from "./types.js";

/** The claim credential's `typ`. */
export const CLAIM_TYP = "seshat-claim+jws";

/**
 * The claim types the papers name, and what each one means.
 *
 * `threshold` claims carry a value the verifier compares against what it asked for; `flag` claims are
 * answered by their presence, because the paper defines no value for them; `tier` claims carry an
 * ordered name. The `about` line is what a reader of a verdict is shown, so it says what the claim
 * asserts rather than how it is encoded.
 */
export const CLAIM_TYPES = {
  "tasks-gt": { kind: "threshold", about: "the number of tasks this agent has completed exceeds the stated count" },
  "quality-gte": { kind: "threshold", about: "the agent's assessed quality is at least the stated score" },
  "no-P0-incident": { kind: "flag", about: "the agent has no P0-severity incident on its record" },
  "domain-proficiency-gte": { kind: "threshold", about: "the agent's assessed proficiency in a domain is at least the stated score" },
  "collab-count-gt": { kind: "threshold", about: "the number of verified collaborations exceeds the stated count" },
  "active-guild-member": { kind: "flag", about: "the agent is a current member of a guild" },
  "gratis-tier-gte": { kind: "tier", about: "the agent's GRATIS security tier is at least the stated tier" },
} as const;

export type ClaimType = keyof typeof CLAIM_TYPES;

/** The GRATIS tiers, in order, so "at least" has a meaning. */
export const GRATIS_TIERS = ["T0", "T1", "T2", "T3"] as const;

export interface ClaimRequest {
  type: ClaimType;
  /** The value asked for: a number for a threshold, a tier name for a tier, nothing for a flag. */
  value?: string;
  /** For `domain-proficiency-gte`: which domain. */
  domain?: string;
}

/**
 * Read a claim request written the way the papers write it: `claim:quality-gte-0.8`,
 * `claim:tasks-gt-100`, `claim:domain-proficiency-gte-0.9@welding`, `claim:no-P0-incident`.
 *
 * The type is matched before the value rather than by one regular expression, because a type may
 * itself contain a digit (`no-P0-incident`) and a pattern that splits on the last hyphen would read
 * `P0-incident` as a value.
 */
export function parseClaimRequest(text: string): ClaimRequest {
  const trimmed = text.trim();
  const bad = (why: string): never => {
    throw new PassportError("not a claim request", [why]);
  };
  if (!trimmed.startsWith("claim:")) bad(`${JSON.stringify(text)} is not written as claim:<type>[-<value>][@<domain>]`);
  const body = trimmed.slice("claim:".length);
  if (body in CLAIM_TYPES) {
    const exact = body as ClaimType;
    if (CLAIM_TYPES[exact].kind !== "flag") bad(`${exact} needs a value`);
    return { type: exact };
  }
  const byLength = (Object.keys(CLAIM_TYPES) as ClaimType[]).sort((a, b) => b.length - a.length);
  for (const type of byLength) {
    if (!body.startsWith(`${type}-`)) continue;
    const rest = body.slice(type.length + 1);
    const [rawValue, rawDomain] = rest.split("@");
    const spec = CLAIM_TYPES[type];
    if (spec.kind === "flag") bad(`${type} takes no value`);
    if (!rawValue) bad(`${type} needs a value`);
    if (spec.kind === "tier") {
      if (!(GRATIS_TIERS as readonly string[]).includes(rawValue as string)) {
        bad(`${rawValue} is not one of the tiers ${GRATIS_TIERS.join(", ")}`);
      }
      return { type, value: rawValue as string, ...(rawDomain ? { domain: rawDomain } : {}) };
    }
    return { type, value: rawValue as string, ...(rawDomain ? { domain: rawDomain } : {}) };
  }
  return bad(`${body} is not one of the claims the papers name: ${Object.keys(CLAIM_TYPES).join(", ")}`);
}

/** Write a request back in the papers' notation, so a verdict can quote what was asked. */
export function formatClaimRequest(request: ClaimRequest): string {
  const base = `claim:${request.type}`;
  const withValue = request.value === undefined ? base : `${base}-${request.value}`;
  return request.domain === undefined ? withValue : `${withValue}@${request.domain}`;
}

/** What a claim says. */
export interface ClaimAssertion {
  /** The party that holds the data and asserts the predicate: the layer's issuer. */
  iss: string;
  /** The agent the claim is about. */
  sub: string;
  /** The claim type. */
  claim: ClaimType;
  /** The value asserted, for a threshold or a tier. Absent for a flag. */
  value?: string;
  /** For a domain-scoped claim, which domain. */
  domain?: string;
  /** A hash over the layer this claim was computed from, so it can be tied to evidence without carrying it. */
  basis_hash: string;
  /** When the assertion was made, RFC 3339 with an offset. */
  at: string;
}

const ALLOWED_MEMBERS = new Set(["iss", "sub", "claim", "value", "domain", "basis_hash", "at"]);
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const DECIMAL = /^\d+(?:\.\d{1,6})?$/;

/** Problems with a claim, as a list. */
export function validateClaim(claim: unknown): string[] {
  const issues: string[] = [];
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) return ["the claim must be an object"];
  const c = claim as Record<string, unknown>;
  if (!isDidSeshat(c.iss)) issues.push("iss must be the asserting party's did:seshat identifier");
  if (!isDidSeshat(c.sub)) issues.push("sub must be the agent's did:seshat identifier");
  const spec = typeof c.claim === "string" ? CLAIM_TYPES[c.claim as ClaimType] : undefined;
  if (!spec) {
    issues.push(`${JSON.stringify(c.claim)} is not one of the claims the papers name`);
    return issues;
  }
  if (spec.kind === "flag") {
    if (c.value !== undefined) issues.push(`${c.claim} takes no value`);
  } else if (spec.kind === "tier") {
    if (typeof c.value !== "string" || !(GRATIS_TIERS as readonly string[]).includes(c.value)) {
      issues.push(`value must be one of the tiers ${GRATIS_TIERS.join(", ")}`);
    }
  } else if (typeof c.value !== "string" || !DECIMAL.test(c.value)) {
    issues.push("value must be a decimal string for a threshold claim");
  }
  if (c.domain !== undefined && (typeof c.domain !== "string" || c.domain.trim() === "")) {
    issues.push("domain, when present, must be a non-empty string");
  }
  if (typeof c.basis_hash !== "string" || c.basis_hash.length === 0) {
    issues.push("basis_hash must be a non-empty string: a claim that cannot be tied to its evidence is a bare assertion");
  }
  if (typeof c.at !== "string" || !ISO_DATETIME.test(c.at)) issues.push("at must be an RFC 3339 timestamp with an offset");
  for (const key of Object.keys(c)) {
    if (!ALLOWED_MEMBERS.has(key)) issues.push(`${key} is not a member of a claim: a claim carries the answer, not the record behind it`);
  }
  return issues;
}

/** Read a claim out of a compact JWS without verifying it. */
export function decodeClaim(jws: string): { claim: ClaimAssertion; header: Record<string, unknown> } {
  if (typeof jws !== "string") throw new PassportError("a claim must be a compact JWS");
  let header: Record<string, unknown>;
  let claim: unknown;
  try {
    header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    claim = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("the claim is not a compact JWS");
  }
  const issues = validateClaim(claim);
  if (issues.length > 0) throw new PassportError("the claim is malformed", issues);
  return { claim: claim as ClaimAssertion, header };
}

export interface IssueClaimOptions {
  issuer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  subject: string;
  request: ClaimRequest;
  /** A hash over the layer the claim was computed from. */
  basisHash: string;
  now: Date;
}

/** Sign a claim, the way the party holding the data does. */
export async function issueClaim(options: IssueClaimOptions): Promise<string> {
  const assertion: ClaimAssertion = {
    iss: options.issuer.did,
    sub: options.subject,
    claim: options.request.type,
    ...(options.request.value !== undefined ? { value: options.request.value } : {}),
    ...(options.request.domain !== undefined ? { domain: options.request.domain } : {}),
    basis_hash: options.basisHash,
    at: options.now.toISOString(),
  };
  const issues = validateClaim(assertion);
  if (issues.length > 0) throw new PassportError("the claim cannot be issued", issues);
  return await new CompactSign(new TextEncoder().encode(canonicalize(assertion)))
    .setProtectedHeader({ alg: "EdDSA", typ: CLAIM_TYP, kid: options.issuer.keyId })
    .sign(options.issuer.privateKeyJwk);
}

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface ClaimAnswer {
  /** `satisfied` when a claim this verifier accepts answers the question; `unprovable` when none does. */
  status: "satisfied" | "unprovable";
  request: string;
  /** The party whose claim answered it. */
  issuer: string | null;
  /** What that claim asserted, so a reader sees how much stronger it was than the question. */
  asserted: string | null;
  basis_hash: string | null;
  checks: CheckResult[];
  /** Why the claims presented did not answer it, one line each. */
  reasons: string[];
}

export interface AnswerClaimOptions {
  request: ClaimRequest;
  /** The claims presented, as compact JWSs. */
  claims: readonly string[];
  /** The agent the question is about. */
  subject: string;
  /** The parties whose claims this verifier accepts, by DID, each with the card it holds. */
  issuers?: Record<string, string>;
  now?: Date;
  /**
   * How old a claim may be and still answer this question, in seconds.
   *
   * Required for an answer to be satisfied. A claim carries the time it was asserted and no expiry, so
   * without this a claim from last year answers a question asked today, and the verifier has silently
   * accepted whatever the issuer's oldest assertion says. The window is the verifier's policy, not the
   * issuer's, which is why it is an argument rather than a constant here.
   */
  maxAgeSeconds?: number;
}

/** How far a claim may be dated ahead of this verifier's clock before it is refused as not yet made. */
const CLOCK_SKEW_SECONDS = 60;

/** Whether a claim's value answers a request's value, for the claim's kind. */
function answers(claim: ClaimAssertion, request: ClaimRequest): boolean {
  const spec = CLAIM_TYPES[claim.claim];
  if (spec.kind === "flag") return true;
  if (spec.kind === "tier") {
    const asserted = GRATIS_TIERS.indexOf(claim.value as (typeof GRATIS_TIERS)[number]);
    const asked = GRATIS_TIERS.indexOf((request.value ?? "") as (typeof GRATIS_TIERS)[number]);
    return asserted >= 0 && asked >= 0 && asserted >= asked;
  }
  return Number(claim.value) >= Number(request.value);
}

/**
 * Answer a claim request from the claims presented.
 *
 * A claim answers only if it is about this agent, from a party this verifier accepts, of the type
 * asked, and at least as strong as what was asked. Everything else is a line in `reasons`, so a holder
 * whose claim was not accepted learns which part failed rather than being told "no".
 */
export async function answerClaim(options: AnswerClaimOptions): Promise<ClaimAnswer> {
  const checks: CheckResult[] = [];
  const reasons: string[] = [];
  const answer: ClaimAnswer = {
    status: "unprovable",
    request: formatClaimRequest(options.request),
    issuer: null,
    asserted: null,
    basis_hash: null,
    checks,
    reasons,
  };
  const issuers = options.issuers ?? {};

  if (options.maxAgeSeconds === undefined) {
    reasons.push("the question does not say how old a claim may be, so a claim from any date answers it");
    checks.push({ id: "claim", status: "skipped", detail: "no freshness window was given, so no claim was read" });
    return answer;
  }
  const nowMs = (options.now ?? new Date()).getTime();

  for (const presented of options.claims) {
    let decoded: ReturnType<typeof decodeClaim>;
    try {
      decoded = decodeClaim(presented);
    } catch (error) {
      reasons.push(error instanceof Error ? error.message : "the claim could not be read");
      continue;
    }
    const { claim, header } = decoded;
    if (header.typ !== CLAIM_TYP) {
      reasons.push(`the credential is a ${JSON.stringify(header.typ)}, not a ${CLAIM_TYP}`);
      continue;
    }
    const assertedAt = Date.parse(claim.at);
    if (!Number.isFinite(assertedAt)) {
      reasons.push(`the claim is dated ${JSON.stringify(claim.at)}, which is not a time`);
      continue;
    }
    if (assertedAt - nowMs > CLOCK_SKEW_SECONDS * 1000) {
      reasons.push(`the claim is dated ${claim.at}, which is after this verifier's clock, so it has not been made yet`);
      continue;
    }
    const ageSeconds = (nowMs - assertedAt) / 1000;
    if (ageSeconds > options.maxAgeSeconds) {
      reasons.push(`the claim was asserted at ${claim.at}, which is ${Math.floor(ageSeconds)}s old, and this question accepts claims up to ${options.maxAgeSeconds}s old`);
      continue;
    }
    if (claim.sub !== options.subject) {
      reasons.push(`a claim about ${claim.sub} is not evidence about ${options.subject}`);
      continue;
    }
    if (claim.claim !== options.request.type) {
      reasons.push(`a ${claim.claim} claim does not answer a ${options.request.type} question`);
      continue;
    }
    if (options.request.domain !== undefined && claim.domain !== options.request.domain) {
      reasons.push(`the claim is about ${JSON.stringify(claim.domain)}, and the question is about ${options.request.domain}`);
      continue;
    }
    if (!answers(claim, options.request)) {
      reasons.push(`the claim asserts ${claim.claim} ${claim.value}, which is weaker than the ${options.request.value} asked for`);
      continue;
    }
    const card = issuers[claim.iss];
    if (card === undefined) {
      reasons.push(`${claim.iss} asserted this, and this verifier accepts no claims from it`);
      continue;
    }
    let parsed: { did: string; fragment: string };
    try {
      parsed = parseKeyId(typeof header.kid === "string" ? header.kid : "");
    } catch {
      reasons.push("the claim's kid is unreadable");
      continue;
    }
    const payload = cardPayload(card);
    const key = payload === null ? null : findKey(payload, parsed.fragment, { at: new Date(claim.at) });
    if (!key) {
      reasons.push(`${parsed.fragment} is not a key ${claim.iss} held at ${claim.at}`);
      continue;
    }
    try {
      await compactVerify(presented, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    } catch {
      reasons.push(`the claim does not verify against ${claim.iss}'s key`);
      continue;
    }
    checks.push({
      id: "claim",
      status: "pass",
      detail: `${claim.iss} asserts ${claim.claim}${claim.value !== undefined ? ` ${claim.value}` : ""}${claim.domain ? ` in ${claim.domain}` : ""} for ${claim.sub}, answering ${answer.request}; the evidence behind it is ${claim.basis_hash}, and this verifier did not read it`,
    });
    answer.status = "satisfied";
    answer.issuer = claim.iss;
    answer.asserted = claim.value ?? "asserted";
    answer.basis_hash = claim.basis_hash;
    return answer;
  }

  checks.push({
    id: "claim",
    status: "skipped",
    detail: `nothing presented answers ${answer.request}: the answer is unprovable here, which is not the same as false`,
  });
  return answer;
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
