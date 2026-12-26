// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Delegation: a signed grant, actions bound to it, and a scope check that refuses creep (R-088).
 *
 * KRS-028 §4.2 asks for four things of a delegation: a clear scope, revocability, auditability, and
 * resistance to scope creep. It also puts two different burdens in one sentence - "every delegated action
 * is cryptographically attributable to its authorised scope" and "all delegated actions logged on-chain
 * via the Open Agent Passport". Only the first is a property this protocol can hold. So:
 *
 * - **Attribution is cryptographic.** A grant is signed by the principal and names the delegate, the
 *   authority layer, an explicit permission set and an expiry. Every action is signed by the delegate and
 *   binds the hash of the grant it acts under, so an action cannot be moved to a different grant, and a
 *   party holding the grant and the action can tell which delegate acted under which authority.
 * - **Scope creep is refused, not noted.** An action outside the permission set does not verify, and the
 *   verdict carries a suspension signal, which is the response the paper names (ACCORD suspension) minus
 *   the ACCORD: this protocol says what should happen and cannot make it happen.
 * - **The log is a local hash-chained log.** Not a chain. A hash chain proves ordering and tamper-evidence
 *   to someone who holds the head; it proves nothing about agreement between parties, because consensus is
 *   not something a log can provide. The name in the code and the row both say so.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a delegation grant carries. */
export const DELEGATION_GRANT_TYP = "seshat-delegation-grant+jws";
/** The JWS type a delegated action carries. */
export const DELEGATED_ACTION_TYP = "seshat-delegated-action+jws";

/**
 * The paper's four delegation layers, most restrictive first.
 *
 * L1 is the immutable scope - "this agent may never access treasury without multi-sig" - and the paper
 * gives it no way out, so this build does not let an L1 scope be handed on at all.
 */
export const DELEGATION_LAYERS = ["L1", "L2", "L3", "L4"] as const;
export type DelegationLayer = (typeof DELEGATION_LAYERS)[number];

/** How permissive a layer is: L1 is the narrowest, L4 the widest. */
const PERMISSIVENESS: Record<DelegationLayer, number> = { L1: 1, L2: 2, L3: 3, L4: 4 };

/** A permission is `resource:action`. Exact match only: a wildcard is where scope creep lives. */
export interface Permission {
  resource: string;
  action: string;
}

export interface DelegationGrantClaims {
  /** The principal delegating. */
  iss: string;
  /** The delegate. */
  sub: string;
  iat: string;
  /** The authority layer the grant sits at. */
  layer: DelegationLayer;
  /** The exact permissions granted, and nothing implied. */
  scope: Permission[];
  /** When the grant stops being usable. */
  exp: string;
}

export interface IssueDelegationGrantOptions {
  delegate: string;
  layer: DelegationLayer;
  scope: Permission[];
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  /** When the grant expires. Required: a grant with no end is an authority nobody can withdraw in time. */
  expiresAt: Date;
}

/** Build and sign a delegation grant. */
export async function issueDelegationGrant(options: IssueDelegationGrantOptions): Promise<string> {
  if (!DELEGATION_LAYERS.includes(options.layer)) {
    throw new PassportError(`layer must be one of ${DELEGATION_LAYERS.join(", ")}, got ${JSON.stringify(options.layer)}`);
  }
  if (options.scope.length === 0) {
    throw new PassportError("a grant with an empty scope delegates nothing", ["state the permissions or do not issue the grant"]);
  }
  const seen = new Set<string>();
  for (const permission of options.scope) {
    const key = `${permission.resource}:${permission.action}`;
    if (!/^[a-z0-9][a-z0-9._-]*$/.test(permission.resource) || !/^[a-z0-9][a-z0-9._-]*$/.test(permission.action)) {
      throw new PassportError(
        `a permission is "resource:action" with lowercase names, got ${JSON.stringify(key)}`,
        ["a wildcard or a free-form string cannot be checked against an action"],
      );
    }
    if (seen.has(key)) throw new PassportError(`the scope lists ${key} twice`);
    seen.add(key);
  }
  if (options.expiresAt.getTime() <= options.now.getTime()) {
    throw new PassportError("a grant cannot expire before or when it is issued");
  }
  const claims: DelegationGrantClaims = {
    iss: options.signer.did,
    sub: options.delegate,
    iat: options.now.toISOString(),
    layer: options.layer,
    scope: options.scope,
    exp: options.expiresAt.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: DELEGATION_GRANT_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

/** Read a grant without verifying it. Only for callers that verify first; see `verifyDelegationGrant`. */
export function readDelegationGrant(compact: string): DelegationGrantClaims {
  const parts = compact.split(".");
  if (parts.length !== 3) throw new PassportError("a delegation grant is a compact JWS with three parts");
  return JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as DelegationGrantClaims;
}

export interface GrantVerdict {
  valid: boolean;
  claims: DelegationGrantClaims | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/** Verify a grant: its signature, its shape, and that it is still inside its window. */
export async function verifyDelegationGrant(
  compact: string,
  options: { principalKeyJwk: Record<string, unknown>; now: Date },
): Promise<GrantVerdict> {
  const checks: GrantVerdict["checks"] = [];
  let claims: DelegationGrantClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(compact, options.principalKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== DELEGATION_GRANT_TYP) {
      return {
        valid: false,
        claims: null,
        checks: [{ id: "type", status: "fail", detail: `the grant's type is ${JSON.stringify(protectedHeader.typ)}, not ${DELEGATION_GRANT_TYP}` }],
      };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as DelegationGrantClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by the principal ${claims.iss}` });
  } catch (error) {
    return {
      valid: false,
      claims: null,
      checks: [{ id: "signature", status: "fail", detail: `the grant did not verify: ${error instanceof Error ? error.message : String(error)}` }],
    };
  }
  const expiresAt = Date.parse(claims.exp);
  const expired = !Number.isNaN(expiresAt) && options.now.getTime() > expiresAt;
  checks.push({
    id: "window",
    status: expired ? "fail" : "pass",
    detail: expired ? `the grant expired at ${claims.exp}` : `inside the grant's window, to ${claims.exp}`,
  });
  return { valid: checks.every((check) => check.status === "pass"), claims, checks };
}

export interface DelegatedActionClaims {
  /** The delegate acting. */
  iss: string;
  /** The principal the action is for, copied from the grant so a reader needs only the action. */
  sub: string;
  /** The hash of the exact grant this action is taken under. */
  grant_hash: string;
  iat: string;
  /** What was done. */
  action: Permission;
}

export interface IssueDelegatedActionOptions {
  grant: string;
  action: Permission;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Build and sign a delegated action, bound to the hash of the grant it acts under. */
export async function issueDelegatedAction(options: IssueDelegatedActionOptions): Promise<string> {
  const grant = readDelegationGrant(options.grant);
  if (grant.sub !== options.signer.did) {
    throw new PassportError(
      `the grant delegates to ${grant.sub} and this action is signed by ${options.signer.did}`,
      ["an action signed by anyone but the delegate is not attributable to the delegation"],
    );
  }
  const claims: DelegatedActionClaims = {
    iss: options.signer.did,
    sub: grant.iss,
    grant_hash: sha3_256Hex(options.grant),
    iat: options.now.toISOString(),
    action: options.action,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: DELEGATED_ACTION_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface DelegationRevocation {
  /** The hash of the grant being revoked. */
  grant_hash: string;
  /** When the revocation took effect. */
  revoked_at: string;
}

export interface DelegatedActionVerdict {
  valid: boolean;
  /** True when the action fell outside the granted scope, which the paper answers with suspension. */
  suspension_signal: boolean;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
  claims: DelegatedActionClaims | null;
}

/**
 * Check a delegated action against the grant it names.
 *
 * The order matters for what a failure means: a bad signature is an action nobody can attribute; a grant
 * hash that does not match is an action trying to borrow another grant's authority; an action outside the
 * scope is scope creep, and carries the suspension signal.
 */
export async function verifyDelegatedAction(options: {
  action: string;
  grant: string;
  principalKeyJwk: Record<string, unknown>;
  delegateKeyJwk: Record<string, unknown>;
  now: Date;
  revocations?: DelegationRevocation[];
}): Promise<DelegatedActionVerdict> {
  const checks: DelegatedActionVerdict["checks"] = [];
  const fail = (suspension_signal = false): DelegatedActionVerdict => ({
    valid: false,
    suspension_signal,
    checks,
    claims: null,
  });

  let claims: DelegatedActionClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(options.action, options.delegateKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== DELEGATED_ACTION_TYP) {
      checks.push({ id: "type", status: "fail", detail: `the action's type is ${JSON.stringify(protectedHeader.typ)}, not ${DELEGATED_ACTION_TYP}` });
      return fail();
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as DelegatedActionClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    checks.push({ id: "signature", status: "fail", detail: `the action did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return fail();
  }

  // The grant's window is checked at the moment the action claims it happened, not at verification time:
  // a grant that has since expired does not retroactively invalidate an action taken while it was live, and
  // an action dated after expiry is refused however long afterwards it is checked.
  const actedAtMs = Date.parse(claims.iat);
  const grantVerdict = await verifyDelegationGrant(options.grant, {
    principalKeyJwk: options.principalKeyJwk,
    now: Number.isNaN(actedAtMs) ? options.now : new Date(actedAtMs),
  });
  checks.push(...grantVerdict.checks);
  if (!grantVerdict.valid || grantVerdict.claims === null) return fail();
  const grant = grantVerdict.claims;

  const bound = claims.grant_hash === sha3_256Hex(options.grant);
  checks.push({
    id: "binding",
    status: bound ? "pass" : "fail",
    detail: bound
      ? "the action names the hash of the grant presented with it"
      : "the action names a different grant than the one presented: an action cannot borrow another grant's authority",
  });
  if (!bound) return fail();

  const isDelegate = claims.iss === grant.sub;
  checks.push({
    id: "delegate",
    status: isDelegate ? "pass" : "fail",
    detail: isDelegate ? `${claims.iss} is the delegate on this grant` : `${claims.iss} is not the delegate on this grant, which names ${grant.sub}`,
  });
  if (!isDelegate) return fail();

  const actedAt = Date.parse(claims.iat);
  const issuedAt = Date.parse(grant.iat);
  const inWindow = !Number.isNaN(actedAt) && actedAt >= issuedAt && actedAt <= Date.parse(grant.exp);
  checks.push({
    id: "action_window",
    status: inWindow ? "pass" : "fail",
    detail: inWindow
      ? `the action at ${claims.iat} falls inside the grant's window`
      : `the action at ${claims.iat} falls outside the grant's window ${grant.iat} to ${grant.exp}`,
  });
  if (!inWindow) return fail();

  const revoked = (options.revocations ?? []).find((entry) => entry.grant_hash === claims.grant_hash);
  if (revoked !== undefined) {
    const afterRevocation = actedAt >= Date.parse(revoked.revoked_at);
    checks.push({
      id: "revocation",
      status: afterRevocation ? "fail" : "pass",
      detail: afterRevocation
        ? `the grant was revoked at ${revoked.revoked_at}, before this action`
        : `the grant was revoked at ${revoked.revoked_at}, after this action`,
    });
    if (afterRevocation) return fail();
  } else {
    checks.push({ id: "revocation", status: "pass", detail: "the grant is not revoked" });
  }

  const permitted = grant.scope.some(
    (permission) => permission.resource === claims.action.resource && permission.action === claims.action.action,
  );
  checks.push({
    id: "scope",
    status: permitted ? "pass" : "fail",
    detail: permitted
      ? `${claims.action.resource}:${claims.action.action} is in the granted scope`
      : `${claims.action.resource}:${claims.action.action} is not in the granted scope (${grant.scope.map((p) => `${p.resource}:${p.action}`).join(", ")}): scope creep`,
  });
  if (!permitted) return fail(true);

  return { valid: true, suspension_signal: false, checks, claims };
}

/**
 * Sub-delegation: the delegate hands part of its authority on.
 *
 * Refused when the child scope reaches beyond the parent's, when the child sits at a more permissive layer
 * than the parent, and always from L1, which the paper makes immutable.
 */
export function assertSubDelegation(parent: DelegationGrantClaims, child: { layer: DelegationLayer; scope: Permission[] }): void {
  if (parent.layer === "L1") {
    throw new PassportError("an L1 scope is immutable and cannot be sub-delegated", ["the paper gives L1 no path out: multi-sig confirmation is the only way past it"]);
  }
  if (PERMISSIVENESS[child.layer] > PERMISSIVENESS[parent.layer]) {
    throw new PassportError(
      `a ${child.layer} sub-grant would be more permissive than the ${parent.layer} grant it comes from`,
      ["authority narrows as it is handed on"],
    );
  }
  const allowed = new Set(parent.scope.map((permission) => `${permission.resource}:${permission.action}`));
  const beyond = child.scope.filter((permission) => !allowed.has(`${permission.resource}:${permission.action}`));
  if (beyond.length > 0) {
    throw new PassportError(
      `the sub-grant reaches beyond the parent's scope: ${beyond.map((p) => `${p.resource}:${p.action}`).join(", ")}`,
      ["a delegate cannot grant what it does not hold"],
    );
  }
}

export interface ActionLogEntry {
  /** What the action was. */
  action: Permission;
  /** Who took it. */
  actor: string;
  /** The grant it acted under. */
  grant_hash: string;
  /** When. */
  at: string;
  /** The previous entry's hash, or the empty string for the first. */
  prev: string;
  /** This entry's hash over everything above. */
  hash: string;
}

/**
 * A local hash-chained log of delegated actions.
 *
 * The name is the honest part. A hash chain gives a holder of the head an ordering and a way to see that
 * an entry was changed; it gives no agreement between parties, no replication and no protection against a
 * writer who keeps two chains. That is what "on-chain" would add and what this does not do.
 */
export class LocalActionLog {
  private readonly entries: ActionLogEntry[] = [];

  /** Append an action and return its entry. */
  append(entry: { action: Permission; actor: string; grant_hash: string; at: string }): ActionLogEntry {
    const prev = this.entries.length === 0 ? "" : (this.entries[this.entries.length - 1] as ActionLogEntry).hash;
    const body = { action: entry.action, actor: entry.actor, grant_hash: entry.grant_hash, at: entry.at, prev };
    const full: ActionLogEntry = { ...body, hash: sha3_256Hex(canonicalize(body)) };
    this.entries.push(full);
    return full;
  }

  /** The head hash: the value a verifier pins to say "my log is not older than yours". */
  head(): string {
    return this.entries.length === 0 ? "" : (this.entries[this.entries.length - 1] as ActionLogEntry).hash;
  }

  /** Every entry, oldest first. */
  all(): ActionLogEntry[] {
    return [...this.entries];
  }

  /** Check the chain: each entry's hash over its own body, and each `prev` matching the entry before it. */
  verify(): { valid: boolean; broken_at: number | null; detail: string } {
    let prev = "";
    for (let index = 0; index < this.entries.length; index += 1) {
      const entry = this.entries[index] as ActionLogEntry;
      const body = { action: entry.action, actor: entry.actor, grant_hash: entry.grant_hash, at: entry.at, prev };
      if (entry.prev !== prev) {
        return { valid: false, broken_at: index, detail: `entry ${index} points at ${JSON.stringify(entry.prev)}, and the entry before it hashes to ${JSON.stringify(prev)}` };
      }
      const recomputed = sha3_256Hex(canonicalize(body));
      if (recomputed !== entry.hash) {
        return { valid: false, broken_at: index, detail: `entry ${index} states ${entry.hash} and its own body hashes to ${recomputed}` };
      }
      prev = entry.hash;
    }
    return { valid: true, broken_at: null, detail: `${this.entries.length} entries, head ${this.head()}` };
  }
}
