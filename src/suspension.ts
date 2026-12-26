// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Suspension Record: what the ladder's repetition route rests on (R-089, SPEC §12.54).
 *
 * KRS-037 §5.1's ladder reaches exclusion two ways. One is the drift boundary. The other is
 * `S -->|تكرار أو عدم امتثال| E`: a suspension repeated, or a suspension the agent did not comply with. The
 * second route needs something a reader can check, or an exclusion on it is a claim about history that nobody
 * can look at.
 *
 * This module is that record: a signed statement by an authority that it suspended an agent, when, until
 * when, on what drift and evidence, and - once it knows - whether the agent complied. It carries its own
 * hash, which is what an exclusion event names when it excludes on repetition. A verifier holding the record
 * can check the signature, the authority, the subject, and the compliance flag; a verifier that cannot
 * resolve one of the named records refuses the exclusion rather than assuming the history was there.
 *
 * What it is not: proof that the suspension happened. A signature proves who wrote the record. The point of
 * the record is that the exclusion names something specific and falsifiable, so a reader can go and check it
 * against the authority that wrote it - which is more than a number in an event can offer.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a suspension record carries. */
export const SUSPENSION_TYP = "seshat-suspension+jws";

export interface SuspensionClaims {
  /** The authority that suspended the agent. */
  iss: string;
  /** The suspended agent. */
  sub: string;
  iat: string;
  /** When the suspension ends. History is not erased by it ending, so nothing here refuses an expired record. */
  until: string;
  /** The drift the suspension rested on, carried for a reader. It is not re-checked against the ladder. */
  drift: number;
  /** The hash of the evidence bundle the authority decided on. */
  evidence_hash: string;
  /** Whether the agent complied while suspended, once the authority has decided. The ladder's "عدم امتثال". */
  complied?: boolean;
}

/** The hash an exclusion event names when it rests on this record. */
export function suspensionHash(record: string): string {
  return sha3_256Hex(record);
}

export interface IssueSuspensionOptions {
  subject: string;
  drift: number;
  until: Date;
  complied?: boolean;
  evidence_hash: string;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Build and sign a suspension record. */
export async function issueSuspension(options: IssueSuspensionOptions): Promise<string> {
  if (!(options.drift >= 0 && options.drift <= 1)) {
    throw new PassportError(`drift is an index in [0, 1], got ${JSON.stringify(options.drift)}`);
  }
  if (!/^[A-Za-z0-9_-]{16,}$/.test(options.evidence_hash)) {
    throw new PassportError(`evidence_hash looks like a hash, got ${JSON.stringify(options.evidence_hash)}`, [
      "a suspension with nothing behind it is a decision nobody can review",
    ]);
  }
  if (options.until.getTime() <= options.now.getTime()) {
    throw new PassportError("a suspension has to end after it starts");
  }
  const claims: SuspensionClaims = {
    iss: options.signer.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    until: options.until.toISOString(),
    drift: options.drift,
    evidence_hash: options.evidence_hash,
    ...(options.complied === undefined ? {} : { complied: options.complied }),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: SUSPENSION_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface SuspensionVerdict {
  valid: boolean;
  claims: SuspensionClaims | null;
  /** The hash the exclusion event names this record by. */
  hash: string | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check a suspension record against the authorities a verifier names.
 *
 * The same rule the exclusion intake follows: a valid signature proves who signed, not who may suspend
 * anyone. A verifier that names no authority cannot resolve a suspension from anyone, which is a
 * configuration error rather than trust-nothing.
 */
export async function verifySuspension(
  record: string,
  options: { authorityKeyJwk: Record<string, unknown>; trustedAuthorities: string[] },
): Promise<SuspensionVerdict> {
  const checks: SuspensionVerdict["checks"] = [];
  const refuse = (): SuspensionVerdict => ({ valid: false, claims: null, hash: null, checks });

  let claims: SuspensionClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(record, options.authorityKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== SUSPENSION_TYP) {
      checks.push({
        id: "type",
        status: "fail",
        detail: `the record's type is ${JSON.stringify(protectedHeader.typ)}, not ${SUSPENSION_TYP}: it is not a suspension`,
      });
      return refuse();
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as SuspensionClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    checks.push({ id: "signature", status: "fail", detail: `the record did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return refuse();
  }

  if (options.trustedAuthorities.length === 0) {
    throw new PassportError("a verifier that names no authority cannot accept a suspension from anyone", [
      "pass the Institutional Alignment authorities this verifier recognises",
    ]);
  }
  const named = options.trustedAuthorities.includes(claims.iss);
  checks.push({
    id: "authority",
    status: named ? "pass" : "fail",
    detail: named
      ? `${claims.iss} is an authority this verifier names`
      : `${claims.iss} is not an authority this verifier names (${options.trustedAuthorities.join(", ")})`,
  });
  if (!named) return refuse();

  return { valid: true, claims, hash: suspensionHash(record), checks };
}
