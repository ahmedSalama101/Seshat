// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The revocation record: one signed statement that a DID was revoked, by which authority, for which
 * reason, at which instant (SPEC §12.26, R-037).
 *
 * The build could already revoke - a status list says a credential is out, and a passport's own
 * `revocation_status` is read by the verdict (§12.55) - but neither of them says *why*, and neither is
 * a statement a party can carry to somebody who was not there. A status list is a bit at an index: it
 * answers "is this one out?" and nothing else. The paper asks for a record, so this is the record.
 *
 * Three things it is careful about:
 *
 *   - **The reason comes from a published set.** A free-text reason is a field nobody can check, and a
 *     reader comparing two revocations has no way to tell a compromise from a retirement. A code the
 *     protocol publishes is checkable, and a code outside the set is refused rather than carried.
 *   - **The authority is named, and there are exactly three.** The papers name self-suspension, a
 *     security suspension and a governance revocation; the record says which of them acted, so a
 *     reader can tell the agent's own word from its registry's. Which parties may speak for which
 *     authority is the verifier's policy, not something the record can prove about itself.
 *   - **It is signed, and the signature is checked against a key the caller resolves.** The record is
 *     evidence only if the reader can say who made it. Nothing here fetches a key: the caller hands
 *     one in, the same rule as everywhere else in this protocol.
 *
 * What it does not do: it does not broadcast itself, and it does not make a revocation reach a
 * verifier that never looks. Those are R-037's other two clauses and they need a network, which is
 * the scope statement's business rather than this module's.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The record's `typ`, so a JWS for something else cannot be passed off as a revocation record. */
export const REVOCATION_RECORD_TYP = "seshat-revocation-record+jws";

/** The three authorities the papers name, and no fourth (R-036). */
export const REVOCATION_AUTHORITIES = ["self", "security", "governance"] as const;
export type RevocationAuthority = (typeof REVOCATION_AUTHORITIES)[number];

/**
 * The published reason codes.
 *
 * Small on purpose: a code is worth having only if a reader knows what it means, and every code here
 * says something a relying party can act on. A reason that is not one of these is refused rather than
 * carried as text, because text nobody can check is the field this record exists to replace.
 */
export const REVOCATION_REASONS = [
  /** The agent or its owner ended it. */
  "owner-request",
  /** A key the DID relied on was compromised. */
  "key-compromise",
  /** The agent stopped operating. */
  "agent-retired",
  /** A security incident attributed to the agent. */
  "security-incident",
  /** The agent broke the terms it was accredited under. */
  "terms-violation",
  /** A later version of this identity replaces it. */
  "superseded",
] as const;
export type RevocationReason = (typeof REVOCATION_REASONS)[number];

/** What a record states. Every member is read by `verifyRevocationRecord`; none is decoration. */
export interface RevocationRecordClaims {
  /** Who signed the record. The authority speaks through this DID, and the verifier decides if it may. */
  iss: string;
  /** The DID that was revoked. */
  sub: string;
  /** When the record was made, RFC 3339. */
  iat: string;
  /** Which of the three authorities acted. */
  authority: RevocationAuthority;
  /** One code from the published set. */
  reason: RevocationReason;
  /** When the revocation takes effect. Never earlier than `iat`: a record cannot act before it exists. */
  effective_at: string;
}

export interface IssueRevocationRecordOptions {
  /** The DID being revoked. */
  subject: string;
  authority: RevocationAuthority;
  reason: RevocationReason;
  /** The signer: the agent's own key for `self`, the authority's key otherwise. */
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  /** When it takes effect. Defaults to `now`. An earlier instant is refused. */
  effectiveAt?: Date;
}

/** Build and sign a revocation record. */
export async function issueRevocationRecord(options: IssueRevocationRecordOptions): Promise<string> {
  if (!REVOCATION_AUTHORITIES.includes(options.authority)) {
    throw new PassportError(`authority must be one of ${REVOCATION_AUTHORITIES.join(", ")}, got ${JSON.stringify(options.authority)}`);
  }
  if (!REVOCATION_REASONS.includes(options.reason)) {
    throw new PassportError(
      `reason must be one of ${REVOCATION_REASONS.join(", ")}, got ${JSON.stringify(options.reason)}`,
      ["a reason outside the published set is a field nobody can check"],
    );
  }
  const effective = options.effectiveAt ?? options.now;
  if (effective.getTime() < options.now.getTime()) {
    throw new PassportError("a revocation cannot take effect before the record that states it exists");
  }
  const claims: RevocationRecordClaims = {
    iss: options.signer.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    authority: options.authority,
    reason: options.reason,
    effective_at: effective.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: REVOCATION_RECORD_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

/** One check's outcome, the same shape every verdict in this protocol uses. */
export interface RevocationCheck {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface RevocationRecordVerdict {
  valid: boolean;
  claims: RevocationRecordClaims | null;
  checks: RevocationCheck[];
  errors: string[];
}

export interface VerifyRevocationRecordOptions {
  /** Resolve the signing key by `kid`. Configuration, never taken from the record. */
  resolveKey: (keyId: string) => Record<string, unknown> | null;
  /** The instant to judge `iat` against. */
  now: Date;
  /** Clock skew allowed on `iat`, in seconds. Defaults to 60, as everywhere else here. */
  clockSkewSeconds?: number;
  /**
   * Which DIDs may speak for which authority, from the verifier's own configuration.
   *
   * Omitted means the record's authority is carried and not judged, and the verdict says so: a
   * verifier that has not said who may revoke what has not said anything, and inventing that answer
   * would be the verifier deciding policy it was never given.
   */
  authorityPolicy?: Partial<Record<RevocationAuthority, readonly string[]>>;
}

/** Read a record's header without verifying it. */
function headerOf(jws: string): { typ?: unknown; kid?: unknown; alg?: unknown } {
  try {
    return JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as {
      typ?: unknown;
      kid?: unknown;
      alg?: unknown;
    };
  } catch {
    return {};
  }
}

/** Verify a revocation record against a key the caller resolves, and judge it against the caller's policy. */
export async function verifyRevocationRecord(
  jws: string,
  options: VerifyRevocationRecordOptions,
): Promise<RevocationRecordVerdict> {
  const checks: RevocationCheck[] = [];
  const errors: string[] = [];
  const skew = (options.clockSkewSeconds ?? 60) * 1000;
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });

  const header = headerOf(jws);
  if (header.typ !== REVOCATION_RECORD_TYP) {
    fail("record-type", `the header says ${JSON.stringify(header.typ)}, not ${REVOCATION_RECORD_TYP}: a record of something else is not this record`);
    return { valid: false, claims: null, checks, errors };
  }
  if (header.alg !== "EdDSA") {
    fail("record-algorithm", `the record is signed with ${JSON.stringify(header.alg)}; this protocol signs with EdDSA`);
    return { valid: false, claims: null, checks, errors };
  }
  const keyId = typeof header.kid === "string" ? header.kid : null;
  if (keyId === null) {
    fail("record-key", "the record names no key id, so there is nothing to resolve");
    return { valid: false, claims: null, checks, errors };
  }
  const key = options.resolveKey(keyId);
  if (key === null) {
    fail("record-key", `no key is held for ${keyId}, so the signature cannot be checked and nothing here is evidence`);
    return { valid: false, claims: null, checks, errors };
  }

  let payload: Uint8Array;
  try {
    ({ payload } = await compactVerify(jws, key as never));
  } catch (error) {
    fail("record-signature", `the signature does not check out: ${(error as Error).message}`);
    return { valid: false, claims: null, checks, errors };
  }
  pass("record-signature", `signed by ${keyId}`);

  let claims: RevocationRecordClaims;
  try {
    claims = JSON.parse(new TextDecoder().decode(payload)) as RevocationRecordClaims;
  } catch {
    fail("record-claims", "the payload is not JSON");
    return { valid: false, claims: null, checks, errors };
  }

  if (typeof claims.sub !== "string" || !/^did:seshat:[0-9a-f]{64}$/.test(claims.sub)) {
    fail("record-subject", `sub must be one did:seshat identifier, got ${JSON.stringify(claims.sub)}`);
  } else {
    pass("record-subject", `revokes ${claims.sub}`);
  }

  if (!REVOCATION_AUTHORITIES.includes(claims.authority)) {
    fail("record-authority", `authority must be one of ${REVOCATION_AUTHORITIES.join(", ")}, got ${JSON.stringify(claims.authority)}`);
  } else {
    pass("record-authority", `the ${claims.authority} authority acted`);
  }

  if (!REVOCATION_REASONS.includes(claims.reason)) {
    fail("record-reason", `reason must be one of the published codes, got ${JSON.stringify(claims.reason)}`);
  } else {
    pass("record-reason", `reason ${claims.reason}`);
  }

  const iat = Date.parse(claims.iat);
  if (Number.isNaN(iat)) {
    fail("record-instant", `iat is not a timestamp: ${JSON.stringify(claims.iat)}`);
  } else if (iat > options.now.getTime() + skew) {
    fail("record-instant", `the record is dated ${claims.iat}, later than ${options.now.toISOString()}`);
  } else {
    pass("record-instant", `made at ${claims.iat}`);
  }

  const effective = Date.parse(claims.effective_at);
  if (Number.isNaN(effective)) {
    fail("record-effective", `effective_at is not a timestamp: ${JSON.stringify(claims.effective_at)}`);
  } else if (!Number.isNaN(iat) && effective < iat) {
    fail("record-effective", `it would take effect at ${claims.effective_at}, before it was made at ${claims.iat}`);
  } else {
    pass("record-effective", `effective ${claims.effective_at}`);
  }

  // Who may speak for which authority is the verifier's own answer. Saying nothing is an answer too,
  // and the check says which one it got rather than passing silently.
  if (options.authorityPolicy === undefined) {
    checks.push({
      id: "record-authority-policy",
      status: "skipped",
      detail: "this verifier names no authority policy, so which party may revoke for which authority is carried and not judged",
    });
  } else {
    const allowed = options.authorityPolicy[claims.authority as RevocationAuthority];
    if (allowed === undefined) {
      fail("record-authority-policy", `this verifier names no party for the ${claims.authority} authority, so it cannot accept a record under it`);
    } else if (!allowed.includes(claims.iss)) {
      fail(
        "record-authority-policy",
        `${claims.iss} is not one of the parties this verifier accepts for the ${claims.authority} authority (${allowed.join(", ") || "none"})`,
      );
    } else {
      pass("record-authority-policy", `${claims.iss} may speak for the ${claims.authority} authority, as this verifier configures it`);
    }
  }

  return { valid: errors.length === 0, claims, checks, errors };
}
