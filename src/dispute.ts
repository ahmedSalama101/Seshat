// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The dispute path.
 *
 * Every other file in this protocol makes a claim checkable. None of them answers the question a
 * person asks when a checkable claim turns out to be wrong: "this action should not have happened,
 * and here is why." Without an answer to that, an agent's word is final because nothing can be filed
 * against it.
 *
 * A dispute here is a signed object, and so is its resolution. Both are bound to the action they are
 * about by the action's hash, which is what makes them about that action and not a similar one:
 *
 * - the dispute says who is complaining, about which action, on which grounds, with what evidence;
 * - the resolution says who decided, what they decided, and on what basis;
 * - the two are linked by the dispute's hash, so a resolution cannot be moved to another complaint.
 *
 * One rule carries the weight: the party that filed a dispute cannot resolve it. A resolution by the
 * claimant is refused by name, because a dispute path that lets the complainant also judge is a
 * dispute path that always upholds.
 *
 * Evidence is carried as hashes or URLs, never as bodies: a dispute record that carried the evidence
 * would be a second copy of it, and the copy is what gets argued about.
 */

import { createHash, createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { canonicalize } from "./canonical.js";
import { issuerBinding } from "./signer-binding.js";

export const DISPUTE_TYP = "seshat-dispute+jwt";
export const DISPUTE_RESOLUTION_TYP = "seshat-dispute-resolution+jwt";

/** The grounds a dispute may be filed on. A closed set, so a resolution can be compared with others. */
export const DISPUTE_GROUNDS = [
  /** The action did something other than what was authorized. */
  "outside-authority",
  /** The action was taken on a stale or wrong reading of the agent's status. */
  "status-misread",
  /** The consent presented did not cover what was done. */
  "consent-not-covering",
  /** The record of the action does not match the action. */
  "record-mismatch",
  /** Something else, said in the filing. */
  "other",
] as const;

export type DisputeGround = (typeof DISPUTE_GROUNDS)[number];

export const DISPUTE_OUTCOMES = ["upheld", "rejected", "withdrawn"] as const;
export type DisputeOutcome = (typeof DISPUTE_OUTCOMES)[number];

export interface EvidenceReference {
  /** What kind of evidence: a document, a message, a log entry. */
  kind: string;
  /** The hash of the evidence, when it is held elsewhere by both sides. */
  hash?: string;
  /** Or where it can be read. */
  url?: string;
}

export interface DisputeClaims {
  iss: string;
  /** The DID whose action is disputed. */
  respondent: string;
  /** The hash of the action entry this is about. */
  action_hash: string;
  grounds: DisputeGround;
  /** What happened, in the filer's words. */
  statement: string;
  evidence: EvidenceReference[];
  iat: string;
  jti: string;
}

export interface ResolutionClaims {
  iss: string;
  /** The hash of the dispute this resolves. */
  dispute_hash: string;
  outcome: DisputeOutcome;
  /** Why, in the resolver's words. */
  basis: string;
  iat: string;
  jti: string;
}

export interface SigningKey {
  keyId: string;
  privateKeyJwk: Record<string, unknown>;
}

function sign(typ: string, kid: string, claims: unknown, key: SigningKey): string {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ, kid })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`, "utf8"), createPrivateKey({ key: key.privateKeyJwk as never, format: "jwk" }));
  return `${header}.${payload}.${signature.toString("base64url")}`;
}

function check(compact: string, typ: string, resolveKey: (kid: string) => Record<string, unknown> | null): { errors: string[]; claims: Record<string, unknown> | null } {
  const errors: string[] = [];
  const parts = compact.split(".");
  if (parts.length !== 3) return { errors: ["the object is not a compact JWS"], claims: null };
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    return { errors: ["the object's header or payload is not JSON"], claims: null };
  }
  if (header.typ !== typ) errors.push(`the object is typed ${JSON.stringify(header.typ)} rather than ${typ}`);
  if (header.alg !== "EdDSA") errors.push(`the object is signed with ${JSON.stringify(header.alg)} rather than EdDSA`);
  const key = typeof header.kid === "string" ? resolveKey(header.kid) : null;
  const unbound = issuerBinding(header.kid, (claims as { iss?: unknown }).iss);
  if (unbound !== null) errors.push(unbound);
  if (key === null) {
    errors.push(`no key is held for ${JSON.stringify(header.kid)}`);
  } else {
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), createPublicKey({ key: key as never, format: "jwk" }), Buffer.from(parts[2] as string, "base64url"));
    } catch (error) {
      errors.push(`the object could not be checked: ${(error as Error).message}`);
    }
    if (!verified) errors.push("the signature does not verify");
  }
  return { errors, claims };
}

/** The hash a dispute is filed under, and the one a resolution points at. */
export function objectHash(compact: string): string {
  return createHash("sha256").update(compact).digest("hex");
}

export interface OpenDisputeOptions {
  claimantDid: string;
  respondentDid: string;
  /** The hash of the action entry this is about. */
  actionHash: string;
  grounds: DisputeGround;
  statement: string;
  evidence?: EvidenceReference[];
  key: SigningKey;
  now: Date;
}

/** File a dispute. The filer signs it, so a dispute cannot be filed in someone else's name. */
export function openDispute(options: OpenDisputeOptions): string {
  if (!DISPUTE_GROUNDS.includes(options.grounds)) throw new Error(`${JSON.stringify(options.grounds)} is not a ground a dispute can be filed on`);
  if (typeof options.statement !== "string" || options.statement.trim() === "") throw new Error("a dispute says what happened");
  if (typeof options.actionHash !== "string" || !/^[0-9a-f]{64}$/.test(options.actionHash)) {
    throw new Error("a dispute is about one action, named by its 64-character hash");
  }
  for (const reference of options.evidence ?? []) {
    if (reference.hash === undefined && reference.url === undefined) throw new Error("evidence is a hash or a URL, not a claim with neither");
  }
  const claims: DisputeClaims = {
    iss: options.claimantDid,
    respondent: options.respondentDid,
    action_hash: options.actionHash,
    grounds: options.grounds,
    statement: options.statement,
    evidence: options.evidence ?? [],
    iat: options.now.toISOString(),
    jti: randomUUID(),
  };
  return sign(DISPUTE_TYP, `${options.claimantDid}#${options.key.keyId}`, claims, options.key);
}

export interface VerifyDisputeOptions {
  resolveKey: (kid: string) => Record<string, unknown> | null;
  /** The action this dispute is presented against; a dispute for another action is not this one. */
  actionHash?: string;
}

export function verifyDispute(compact: string, options: VerifyDisputeOptions): { valid: boolean; claims: DisputeClaims | null; errors: string[] } {
  const { errors, claims } = check(compact, DISPUTE_TYP, options.resolveKey);
  if (claims === null) return { valid: false, claims: null, errors };
  const typed = claims as unknown as DisputeClaims;
  if (!DISPUTE_GROUNDS.includes(typed.grounds)) errors.push(`${JSON.stringify(typed.grounds)} is not a ground a dispute can be filed on`);
  if (typeof typed.statement !== "string" || typed.statement.trim() === "") errors.push("the dispute says what happened, and this one does not");
  if (options.actionHash !== undefined && typed.action_hash !== options.actionHash) {
    errors.push("the dispute is about a different action");
  }
  return { valid: errors.length === 0, claims: typed, errors };
}

export interface ResolveDisputeOptions {
  /** The dispute being resolved, as filed. */
  dispute: string;
  outcome: DisputeOutcome;
  basis: string;
  /** The party deciding. */
  resolverDid: string;
  key: SigningKey;
  now: Date;
}

/**
 * Resolve a dispute.
 *
 * The claimant cannot resolve its own filing, and the outcome has to be one the protocol names: a
 * resolution is only worth anything if a reader can compare it with every other resolution.
 */
export function resolveDispute(options: ResolveDisputeOptions): string {
  if (!DISPUTE_OUTCOMES.includes(options.outcome)) throw new Error(`${JSON.stringify(options.outcome)} is not an outcome a dispute can have`);
  if (typeof options.basis !== "string" || options.basis.trim() === "") throw new Error("a resolution says on what basis");
  const parts = options.dispute.split(".");
  if (parts.length !== 3) throw new Error("a dispute is a compact JWS with three parts");
  const filed = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as DisputeClaims;
  if (filed.iss === options.resolverDid) {
    throw new Error(`${options.resolverDid} filed this dispute and cannot also resolve it`);
  }
  const claims: ResolutionClaims = {
    iss: options.resolverDid,
    dispute_hash: objectHash(options.dispute),
    outcome: options.outcome,
    basis: options.basis,
    iat: options.now.toISOString(),
    jti: randomUUID(),
  };
  return sign(DISPUTE_RESOLUTION_TYP, `${options.resolverDid}#${options.key.keyId}`, claims, options.key);
}

export interface VerifyResolutionOptions {
  resolveKey: (kid: string) => Record<string, unknown> | null;
  /** The dispute this resolution is presented with. A resolution for another dispute resolves nothing. */
  dispute: string;
}

export function verifyResolution(
  compact: string,
  options: VerifyResolutionOptions,
): { valid: boolean; claims: ResolutionClaims | null; errors: string[] } {
  const { errors, claims } = check(compact, DISPUTE_RESOLUTION_TYP, options.resolveKey);
  if (claims === null) return { valid: false, claims: null, errors };
  const typed = claims as unknown as ResolutionClaims;
  if (!DISPUTE_OUTCOMES.includes(typed.outcome)) errors.push(`${JSON.stringify(typed.outcome)} is not an outcome a dispute can have`);
  if (typed.dispute_hash !== objectHash(options.dispute)) errors.push("the resolution is about a different dispute");
  const filed = JSON.parse(Buffer.from(options.dispute.split(".")[1] as string, "base64url").toString("utf8")) as DisputeClaims;
  if (typed.iss === filed.iss) errors.push(`${typed.iss} filed this dispute and cannot also resolve it`);
  return { valid: errors.length === 0, claims: typed, errors };
}

/** Where a dispute stands, given what has been filed. */
export function disputeStatus(dispute: string, resolution?: string | null): { status: "open" | "resolved" | "unreadable"; outcome: DisputeOutcome | null } {
  if (dispute.split(".").length !== 3) return { status: "unreadable", outcome: null };
  if (resolution === undefined || resolution === null) return { status: "open", outcome: null };
  const parts = resolution.split(".");
  if (parts.length !== 3) return { status: "unreadable", outcome: null };
  try {
    const claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as ResolutionClaims;
    return { status: "resolved", outcome: claims.outcome ?? null };
  } catch {
    return { status: "unreadable", outcome: null };
  }
}

/** The canonical bytes a dispute is about, when a caller wants to hash an action entry the same way. */
export function actionBindingHash(entry: unknown): string {
  return createHash("sha256").update(canonicalize(entry)).digest("hex");
}
