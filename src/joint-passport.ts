// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A passport two parties hold together, and what it authorises (R-103).
 *
 * An agent that acts for a person is not one identity with two faces: the person is accountable and the agent is
 * the instrument, and the authority between them is scoped, time-bounded and withdrawable. This module is that
 * pair as a signed statement - the human, the agent, the scope the agent may act in, and when the arrangement
 * ends - so a relying party can check the authority rather than infer it from the fact that the two appear
 * together.
 *
 * Revocation is a second statement by the same human, not an edit: a token that could be edited is a token the
 * agent could edit too. A verifier that is shown the revocation refuses, and one that is shown only the original
 * grant still sees a live grant until it asks - which is the honest limit of an offline check and the reason the
 * grant carries its own expiry.
 */

import { CompactSign, compactVerify } from "jose";
import { PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { keyIdFor } from "./didseshat.js";
import type { AgentKeyPair } from "./types.js";

/** What the agent may do while acting for the human. */
export interface JointScope {
  /** Named actions, in the same vocabulary a delegation grant uses. */
  actions: readonly string[];
  /** Domains the authority is limited to. Empty means every domain the human holds. */
  domains?: readonly string[];
}

/** The signed statement: one human, one agent, one scope, one end. */
export interface JointPassportClaims {
  typ: "seshat-joint-passport";
  human_did: string;
  agent_did: string;
  scope: JointScope;
  issued_at: string;
  expires_at: string;
}

/** A withdrawal by the human, which names the grant it withdraws. */
export interface JointRevocationClaims {
  typ: "seshat-joint-revocation";
  human_did: string;
  agent_did: string;
  /** The `jti` of the grant being withdrawn. */
  revokes: string;
  revoked_at: string;
}

function assertClaims(claims: JointPassportClaims): void {
  if (claims.human_did === claims.agent_did) {
    throw new PassportError("a joint passport joins two parties: the human and the agent cannot be one DID");
  }
  if (!Array.isArray(claims.scope.actions) || claims.scope.actions.length === 0) {
    throw new PassportError("a joint passport needs at least one action it authorises, or it authorises nothing");
  }
  for (const instant of [claims.issued_at, claims.expires_at]) {
    if (Number.isNaN(Date.parse(instant))) throw new PassportError(`a joint passport's instants are dates, got ${JSON.stringify(instant)}`);
  }
  if (Date.parse(claims.expires_at) <= Date.parse(claims.issued_at)) {
    throw new PassportError("a joint passport that ends before it starts authorises nothing");
  }
}

/** Issue the pair's statement. Only the human's key can issue it: the agent cannot grant itself authority. */
export async function issueJointPassport(options: {
  humanDid: string;
  agentDid: string;
  scope: JointScope;
  humanKey: AgentKeyPair;
  now?: Date;
  expiresAt: Date;
  jti?: string;
}): Promise<{ compact: string; claims: JointPassportClaims; jti: string }> {
  if (options.humanKey.role !== "assertion" && options.humanKey.role !== "verification") {
    throw new PassportError(`a joint passport is issued by the human's assertion key, got a ${options.humanKey.role} key`);
  }
  const now = options.now ?? new Date();
  const claims: JointPassportClaims = {
    typ: "seshat-joint-passport",
    human_did: options.humanDid,
    agent_did: options.agentDid,
    scope: options.scope,
    issued_at: now.toISOString(),
    expires_at: options.expiresAt.toISOString(),
  };
  assertClaims(claims);
  const jti = options.jti ?? `${options.humanDid}#${now.toISOString()}`;
  const key = await signingKey(options.humanKey);
  const compact = await new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(options.humanDid, options.humanKey.keyId), jti })
    .sign(key);
  return { compact, claims, jti };
}

/** Withdraw a grant. Signed by the human, and it names the grant it withdraws. */
export async function revokeJointPassport(options: {
  grant: { compact: string; jti: string; claims: JointPassportClaims };
  humanKey: AgentKeyPair;
  now?: Date;
}): Promise<string> {
  const now = options.now ?? new Date();
  const claims: JointRevocationClaims = {
    typ: "seshat-joint-revocation",
    human_did: options.grant.claims.human_did,
    agent_did: options.grant.claims.agent_did,
    revokes: options.grant.jti,
    revoked_at: now.toISOString(),
  };
  const key = await signingKey(options.humanKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(options.grant.claims.human_did, options.humanKey.keyId) })
    .sign(key);
}

/**
 * Whether this agent may take this action at this instant.
 *
 * Every reason is reported, not just the first: an action outside the scope and after the end is two facts about
 * the authority, and an operator who hears one of them fixes half the problem.
 */
export async function verifyJointPassport(options: {
  compact: string;
  humanPublicJwk: Record<string, unknown>;
  agentDid: string;
  action: string;
  domain?: string;
  at: Date;
  revocations?: readonly string[];
}): Promise<{ valid: boolean; reasons: string[]; claims: JointPassportClaims | null }> {
  let claims: JointPassportClaims;
  let jti: string | undefined;
  try {
    const { payload, protectedHeader } = await compactVerify(options.compact, options.humanPublicJwk, { algorithms: ["EdDSA"] });
    claims = JSON.parse(new TextDecoder().decode(payload)) as JointPassportClaims;
    jti = typeof protectedHeader.jti === "string" ? protectedHeader.jti : undefined;
  } catch (error) {
    return { valid: false, reasons: [`the human's signature does not verify: ${error instanceof Error ? error.message : String(error)}`], claims: null };
  }
  if (claims.typ !== "seshat-joint-passport") {
    return { valid: false, reasons: [`this is a ${JSON.stringify(claims.typ)}, not a joint passport`], claims: null };
  }
  const reasons: string[] = [];
  if (claims.agent_did !== options.agentDid) reasons.push(`the grant names ${claims.agent_did}, not ${options.agentDid}`);
  if (!claims.scope.actions.includes(options.action)) {
    reasons.push(`${options.action} is not in the grant's scope (${claims.scope.actions.join(", ")})`);
  }
  const domains = claims.scope.domains ?? [];
  if (options.domain !== undefined && domains.length > 0 && !domains.includes(options.domain)) {
    reasons.push(`${options.domain} is outside the domains the grant names`);
  }
  if (options.at.getTime() >= Date.parse(claims.expires_at)) reasons.push(`the grant ended at ${claims.expires_at}`);
  if (options.at.getTime() < Date.parse(claims.issued_at)) reasons.push(`the grant starts at ${claims.issued_at}, which is after ${options.at.toISOString()}`);
  if (jti !== undefined && (options.revocations ?? []).includes(jti)) reasons.push("the human withdrew this grant");
  return { valid: reasons.length === 0, reasons, claims };
}
