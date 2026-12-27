// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The decision point at execution time.
 *
 * Everywhere else in this protocol, authority is checked when it is presented: a passport verifies, a
 * grant verifies, a token verifies. That is the wrong moment for the last check. Between the moment a
 * grant is issued and the moment an action runs, the agent can be suspended, the grant can expire,
 * and the registry's reading of that DID can change - and an action taken on a check made earlier is
 * an action nobody re-authorized.
 *
 * So this is the check made where the work happens, on readings taken then, and it leaves a record of
 * what it saw. Three questions, in the order that costs least to answer first:
 *
 * 1. Is the actor in circulation now? A revoked or deactivated DID is out; a suspended one is out
 *    until the suspension is lifted, and the record says which.
 * 2. Is there authority for this exact action now? A delegated action needs a grant that still
 *    verifies, has not expired, and lists this `resource:action` - exact match, because a wildcard is
 *    where scope creep lives.
 * 3. Does this action need a person's agreement? An action marked as needing consent is not allowed
 *    and not denied: it is held, so the caller asks and comes back with the consent object.
 *
 * The record is what makes the decision checkable afterwards: it carries the checks, the reasons, and
 * a hash over the whole thing, so it can be appended to the action log without being rewritten on the
 * way.
 */

import { createHash } from "node:crypto";
import { canonicalize } from "./canonical.js";
import { verifyConsent } from "./consent.js";
import { verifyDelegationGrant, type Permission } from "./delegation.js";

/** What the registry says about a DID, as of the moment of the decision. */
export type CirculationState = "active" | "suspended" | "revoked" | "deactivated";

export interface StatusReading {
  state: CirculationState;
  /** Why, when the state is not active: the suspension's reason, the revocation's basis. */
  basis?: string;
  /** When the reading was taken, so a stale reading cannot pass as a fresh one. */
  readAt: string;
}

export type ExecutionDecision = "allow" | "deny" | "require-consent";

export interface DecisionRequest {
  /** The DID taking the action. */
  actorDid: string;
  /** The principal the action is for, when it is not the actor's own. */
  principalDid?: string;
  /** What is being done, as `resource:action`. */
  action: Permission;
  /** The registry's reading of the actor, taken for this decision. */
  status: StatusReading;
  /** The grant this action is taken under, when the actor is not the principal. */
  grant?: string;
  /** The principal's key, to check that grant. */
  principalKeyJwk?: Record<string, unknown>;
  /** Actions that need a person's agreement before they run. */
  consentRequiredFor?: Permission[];
  /**
   * The signed consent presented, with the request it must be bound to and the key to check it with.
   * A consent that names a different request is not consent to this one.
   */
  consent?: {
    token: string;
    request: unknown;
    resolveKey: (keyid: string) => Record<string, unknown> | null;
  } | null;
  /** How old a status reading may be, in seconds. Defaults to 60. */
  maxReadingAgeSeconds?: number;
  now: Date;
}

export interface DecisionCheck {
  id: string;
  status: "pass" | "fail" | "hold";
  detail: string;
}

export interface DecisionRecord {
  decision: ExecutionDecision;
  /** The checks in the order they ran, each with what it saw. */
  checks: DecisionCheck[];
  /** One line per reason the decision is not a plain allow. */
  reasons: string[];
  at: string;
  actor: string;
  principal: string | null;
  action: Permission;
  /** SHA-256 over the canonical record without this field, so the record can be logged and compared. */
  hash: string;
}

function samePermission(a: Permission, b: Permission): boolean {
  return a.resource === b.resource && a.action === b.action;
}

/** The hash a record is filed under: over everything it says, so a changed record is a different one. */
export function decisionHash(record: Omit<DecisionRecord, "hash">): string {
  return createHash("sha256").update(canonicalize(record)).digest("hex");
}

/**
 * Decide whether this action may run now.
 *
 * Every refusal names what it saw. A decision that said only "deny" would leave the caller unable to
 * tell a suspension from an expired grant from a missing consent, and those have different answers.
 */
export async function decideExecution(request: DecisionRequest): Promise<DecisionRecord> {
  const checks: DecisionCheck[] = [];
  const reasons: string[] = [];
  const nowSeconds = Math.floor(request.now.getTime() / 1000);

  // 1. In circulation now, on a reading taken for this decision.
  const readAt = Date.parse(request.status.readAt);
  const maxAge = request.maxReadingAgeSeconds ?? 60;
  const readingAge = Number.isNaN(readAt) ? Number.POSITIVE_INFINITY : nowSeconds - Math.floor(readAt / 1000);
  if (readingAge > maxAge) {
    checks.push({
      id: "status-freshness",
      status: "fail",
      detail: Number.isNaN(readAt)
        ? "the status reading carries no readable time"
        : `the status reading is ${readingAge}s old and this decision accepts ${maxAge}s`,
    });
    reasons.push("the registry's reading of this DID is older than this decision accepts");
  } else {
    checks.push({ id: "status-freshness", status: "pass", detail: `the reading was taken ${readingAge}s ago` });
  }
  if (request.status.state !== "active") {
    const basis = request.status.basis === undefined ? "" : `: ${request.status.basis}`;
    checks.push({ id: "circulation", status: "fail", detail: `${request.actorDid} is ${request.status.state}${basis}` });
    reasons.push(`${request.actorDid} is ${request.status.state}${basis}`);
  } else {
    checks.push({ id: "circulation", status: "pass", detail: `${request.actorDid} is active` });
  }

  // 2. Authority for this exact action, checked now.
  if (request.grant !== undefined) {
    if (request.principalKeyJwk === undefined) {
      checks.push({ id: "grant", status: "fail", detail: "a grant was presented and no principal key to check it with" });
      reasons.push("the grant cannot be checked without the principal's key");
    } else {
      const verdict = await verifyDelegationGrant(request.grant, { principalKeyJwk: request.principalKeyJwk, now: request.now });
      if (!verdict.valid) {
        const failed = verdict.checks.filter((check) => check.status === "fail").map((check) => check.detail);
        checks.push({ id: "grant", status: "fail", detail: failed.join("; ") });
        reasons.push("the grant does not hold now");
      } else if (request.principalDid !== undefined && verdict.claims?.sub !== request.actorDid) {
        checks.push({ id: "grant", status: "fail", detail: `the grant delegates to ${verdict.claims?.sub}, not ${request.actorDid}` });
        reasons.push("the grant is not this actor's");
      } else if (!(verdict.claims?.scope ?? []).some((permission) => samePermission(permission, request.action))) {
        checks.push({
          id: "grant",
          status: "fail",
          detail: `the grant's scope does not list ${request.action.resource}:${request.action.action}`,
        });
        reasons.push("the grant does not cover this action");
      } else {
        checks.push({ id: "grant", status: "pass", detail: `the grant covers ${request.action.resource}:${request.action.action}` });
      }
    }
  } else if (request.principalDid !== undefined && request.principalDid !== request.actorDid) {
    checks.push({ id: "grant", status: "fail", detail: `acting for ${request.principalDid} needs a grant and none was presented` });
    reasons.push("an action on a principal's behalf needs a grant");
  } else {
    checks.push({ id: "grant", status: "pass", detail: "the actor is acting for itself" });
  }

  // 3. A person's agreement, where this action needs one.
  const needsConsent = (request.consentRequiredFor ?? []).some((permission) => samePermission(permission, request.action));
  if (needsConsent) {
    const consent = request.consent ?? null;
    if (consent === null) {
      checks.push({ id: "consent", status: "hold", detail: "this action needs a person's agreement and none was presented" });
      reasons.push("this action needs a person's agreement");
    } else {
      const verdict = verifyConsent(consent.token, {
        resolveKey: consent.resolveKey,
        request: consent.request,
        agentDid: request.actorDid,
        now: request.now,
      });
      const named = verdict.claims;
      const covers =
        verdict.valid &&
        named !== null &&
        samePermission(named.action, request.action) &&
        (request.principalDid === undefined || named.iss === request.principalDid);
      checks.push({
        id: "consent",
        status: covers ? "pass" : "hold",
        detail: covers
          ? `a consent signed by ${named?.iss} covers this exact request`
          : `the consent does not cover this request: ${verdict.errors.join("; ") || "it names another person or action"}`,
      });
      if (!covers) reasons.push("this action needs a person's agreement for this request");
    }
  } else {
    checks.push({ id: "consent", status: "pass", detail: "this action needs no consent" });
  }

  const failed = checks.some((check) => check.status === "fail");
  const held = checks.some((check) => check.status === "hold");
  const decision: ExecutionDecision = failed ? "deny" : held ? "require-consent" : "allow";
  const record: Omit<DecisionRecord, "hash"> = {
    decision,
    checks,
    reasons,
    at: request.now.toISOString(),
    actor: request.actorDid,
    principal: request.principalDid ?? null,
    action: request.action,
  };
  return { ...record, hash: decisionHash(record) };
}
