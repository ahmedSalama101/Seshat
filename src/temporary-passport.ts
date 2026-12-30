// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A passport for one collaboration, between two agents, that ends on its own (R-105).
 *
 * Two agents that work together for an afternoon do not need each other's full credentials and should not be given
 * them: what the work needs is a statement that this agent may act, for this purpose, with this peer, until this
 * instant. That is a different object from a passport - narrower than any layer, addressed to one counterparty, and
 * useless to anybody who intercepts it - and it is signed by the agent's own key so the peer can check it offline.
 *
 * The bounds are enforced at verification rather than trusted from the token: a passport shown to the wrong peer,
 * for the wrong purpose, or after its end is refused with the reason, and the refusal is the same whether the
 * holder lied or the token expired.
 */

import { CompactSign, compactVerify } from "jose";
import { PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { keyIdFor } from "./didseshat.js";
import type { AgentKeyPair } from "./types.js";

/** The claims a temporary passport carries. */
export interface TemporaryPassportClaims {
  typ: "seshat-temporary-passport";
  /** The agent the passport is about. */
  agent_did: string;
  /** The one counterparty it may be shown to. */
  peer_did: string;
  /** What the collaboration is for. One purpose, in the issuer's own words. */
  purpose: string;
  /** Actions inside the purpose. */
  actions: readonly string[];
  issued_at: string;
  expires_at: string;
}

/** Issue one. The purpose and the peer are required, because a temporary passport without them is a general one. */
export async function issueTemporaryPassport(options: {
  agentDid: string;
  peerDid: string;
  purpose: string;
  actions: readonly string[];
  key: AgentKeyPair;
  now?: Date;
  expiresAt: Date;
}): Promise<{ compact: string; claims: TemporaryPassportClaims }> {
  if (options.key.role !== "assertion" && options.key.role !== "verification") {
    throw new PassportError(`a temporary passport is signed with an assertion key, got a ${options.key.role} key`);
  }
  if (options.agentDid === options.peerDid) {
    throw new PassportError("a temporary passport is issued to another agent: the peer cannot be the agent itself");
  }
  if (typeof options.purpose !== "string" || options.purpose.trim() === "") {
    throw new PassportError("a temporary passport needs a purpose, or it authorises whatever comes");
  }
  if (options.actions.length === 0) throw new PassportError("a temporary passport needs at least one action");
  const now = options.now ?? new Date();
  if (options.expiresAt.getTime() <= now.getTime()) {
    throw new PassportError("a temporary passport that ends before it starts is not temporary, it is nothing");
  }
  const claims: TemporaryPassportClaims = {
    typ: "seshat-temporary-passport",
    agent_did: options.agentDid,
    peer_did: options.peerDid,
    purpose: options.purpose,
    actions: [...options.actions],
    issued_at: now.toISOString(),
    expires_at: options.expiresAt.toISOString(),
  };
  const key = await signingKey(options.key);
  const compact = await new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(options.agentDid, options.key.keyId) })
    .sign(key);
  return { compact, claims };
}

/** Check one against the peer it was shown to, the purpose it was issued for, and the clock. */
export async function verifyTemporaryPassport(options: {
  compact: string;
  agentPublicJwk: Record<string, unknown>;
  peerDid: string;
  purpose: string;
  action?: string;
  at: Date;
}): Promise<{ valid: boolean; reasons: string[]; claims: TemporaryPassportClaims | null }> {
  let claims: TemporaryPassportClaims;
  try {
    const { payload } = await compactVerify(options.compact, options.agentPublicJwk, { algorithms: ["EdDSA"] });
    claims = JSON.parse(new TextDecoder().decode(payload)) as TemporaryPassportClaims;
  } catch (error) {
    return { valid: false, reasons: [`the agent's signature does not verify: ${error instanceof Error ? error.message : String(error)}`], claims: null };
  }
  if (claims.typ !== "seshat-temporary-passport") {
    return { valid: false, reasons: [`this is a ${JSON.stringify(claims.typ)}, not a temporary passport`], claims: null };
  }
  const reasons: string[] = [];
  if (claims.peer_did !== options.peerDid) reasons.push(`this passport names ${claims.peer_did} as the peer, not ${options.peerDid}`);
  if (claims.purpose !== options.purpose) reasons.push(`this passport is for ${JSON.stringify(claims.purpose)}, not ${JSON.stringify(options.purpose)}`);
  if (options.action !== undefined && !claims.actions.includes(options.action)) {
    reasons.push(`${options.action} is not one of the actions this passport carries (${claims.actions.join(", ")})`);
  }
  if (options.at.getTime() >= Date.parse(claims.expires_at)) reasons.push(`this passport ended at ${claims.expires_at}`);
  if (options.at.getTime() < Date.parse(claims.issued_at)) reasons.push(`this passport starts at ${claims.issued_at}`);
  return { valid: reasons.length === 0, reasons, claims };
}
