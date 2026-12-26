// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A role an authority stands behind, rather than one a DID claims about itself (SPEC §12.13).
 *
 * §7.1 requires a mandated role and an independent key binding before an issuer counts, and §10 is
 * honest about what that buys: "Even role-attested does not prove that DID is a guild, a guard or a
 * registry. An issuer card is self-signed, and a registration is not a vetting." A role string in a
 * card is a label the card's own key wrote. This module makes a role something a verifier can check:
 * a credential issued **about** a DID by an authority the verifier itself named.
 *
 * The three rules, each of which is a way this feature could go wrong:
 *
 *   - **The authority is the verifier's, never a global list.** The same rule the KYC provider (§12.10)
 *     and a voucher source follow: a credential from an authority nobody configured is a claim by a
 *     stranger, and the verdict says so rather than counting it.
 *   - **The default is claim-only.** A verifier that has configured no authority sees exactly what it
 *     saw before: the role string, judged as `role-attested` and no stronger. Nothing that verified
 *     yesterday stops verifying today because this module exists.
 *   - **A policy that requires accreditation fails closed, and says which of the two it judged on.**
 *     `require: true` turns an absent credential into a failure, and every verdict line names whether
 *     the role was accepted as a claim or as an accreditation, so a reader is never left guessing
 *     which one they are looking at.
 */

import { CompactSign, compactVerify } from "jose";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import type { C1CoreIdentity } from "./types.js";

/** The credential's `typ`, so a JWS for something else cannot be passed off as an accreditation. */
export const ROLE_ATTESTATION_TYP = "seshat-role-attestation+jws";

/** The roles the protocol mandates, and the ones an accreditation may name. */
export const ACCREDITABLE_ROLES = [
  "guild",
  "platform",
  "guard",
  "registry",
  "authorised-entity",
  "science-guild",
  "network-monitor",
] as const;
export type AccreditableRole = (typeof ACCREDITABLE_ROLES)[number];

/**
 * What an accreditation says: this authority accredits this DID in this role, from this date.
 *
 * Nothing about the people behind the DID, for the same reason a verified-identity credential carries
 * no documents: an accreditation is a statement about a role, and a role is not a person.
 */
export interface RoleAttestationClaim {
  /** The accrediting authority's DID. */
  iss: string;
  /** The DID being accredited. */
  sub: string;
  /** The role accredited. */
  role: AccreditableRole;
  /** When the accreditation was granted, RFC 3339 with an offset. */
  at: string;
  /** When it lapses, when the authority set a term. Absent means no stated expiry. */
  expires?: string;
}

const ALLOWED_MEMBERS = new Set(["iss", "sub", "role", "at", "expires"]);
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** Problems with a claim, as a list. Empty means it is well formed. */
export function validateRoleAttestationClaim(claim: unknown): string[] {
  const issues: string[] = [];
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) return ["the claim must be an object"];
  const c = claim as Record<string, unknown>;
  if (!isDidSeshat(c.iss)) issues.push("iss must be the accrediting authority's did:seshat identifier");
  if (!isDidSeshat(c.sub)) issues.push("sub must be the accredited DID");
  if (typeof c.role !== "string" || !(ACCREDITABLE_ROLES as readonly string[]).includes(c.role)) {
    issues.push(`role must be one of ${ACCREDITABLE_ROLES.join(", ")}: a role nobody defined is a label, not an accreditation`);
  }
  if (typeof c.at !== "string" || !ISO_DATETIME.test(c.at)) issues.push("at must be an RFC 3339 timestamp with an offset");
  if (c.expires !== undefined && (typeof c.expires !== "string" || !ISO_DATETIME.test(c.expires))) {
    issues.push("expires, when present, must be an RFC 3339 timestamp with an offset");
  }
  for (const key of Object.keys(c)) {
    if (!ALLOWED_MEMBERS.has(key)) {
      issues.push(`${key} is not a member of a role accreditation: it says which role, and nothing about the party holding it`);
    }
  }
  return issues;
}

/** Read a claim out of a compact JWS without verifying it. Throws on anything that is not one. */
export function decodeRoleAttestation(credential: string): { claim: RoleAttestationClaim; header: Record<string, unknown> } {
  if (typeof credential !== "string") throw new PassportError("a role accreditation must be a compact JWS");
  let header: Record<string, unknown>;
  let claim: unknown;
  try {
    header = JSON.parse(Buffer.from(credential.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    claim = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("the role accreditation is not a compact JWS");
  }
  const issues = validateRoleAttestationClaim(claim);
  if (issues.length > 0) throw new PassportError("the role accreditation is malformed", issues);
  return { claim: claim as RoleAttestationClaim, header };
}

export interface IssueRoleAttestationOptions {
  authority: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  subject: string;
  role: AccreditableRole;
  now: Date;
  expires?: string;
}

/** Sign an accreditation, the way an authority does. */
export async function issueRoleAttestation(options: IssueRoleAttestationOptions): Promise<string> {
  const claim: RoleAttestationClaim = {
    iss: options.authority.did,
    sub: options.subject,
    role: options.role,
    at: options.now.toISOString(),
    ...(options.expires ? { expires: options.expires } : {}),
  };
  const issues = validateRoleAttestationClaim(claim);
  if (issues.length > 0) throw new PassportError("the accreditation cannot be issued", issues);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(claim)))
    .setProtectedHeader({ alg: "EdDSA", typ: ROLE_ATTESTATION_TYP, kid: options.authority.keyId })
    .sign(options.authority.privateKeyJwk);
}

export interface RoleAccreditationReading {
  /** What was found and what it is worth. */
  status: "pass" | "fail" | "skipped";
  /** The DID whose role was in question, and the role the layer required. */
  subject: string;
  role: string;
  /** The authority whose credential carried it, when one did. */
  authority: string | null;
  /** `accredited` when a configured authority attested it, `claim-only` when the role was taken from the card. */
  judged_on: "accredited" | "claim-only";
  detail: string;
}

export interface VerifyRoleAccreditationOptions {
  /** The DID whose role is in question: an issuer of a layer. */
  subject: string;
  /** The role the layer requires. */
  role: string;
  /** The accreditations presented about that subject, as compact JWSs. */
  attestations: readonly string[];
  /** The authorities this verifier accepts, by DID, each with the card it holds. */
  authorities?: Record<string, string>;
  /** When true, an absent accreditation fails instead of being reported as a claim. */
  require?: boolean;
  now: Date;
}

/**
 * Decide what a role is worth here: an accreditation from an authority this verifier named, or the
 * card's own claim, and it says which.
 *
 * Never throws on a bad credential: a malformed or mis-signed accreditation is a `fail` line naming
 * what was wrong, because the question is "what is this role worth", and "nothing" is an answer.
 */
export async function verifyRoleAccreditation(options: VerifyRoleAccreditationOptions): Promise<RoleAccreditationReading> {
  const authorities = options.authorities ?? {};
  const base = { subject: options.subject, role: options.role };
  if (options.attestations.length === 0) {
    if (options.require === true) {
      return {
        ...base,
        status: "fail",
        authority: null,
        judged_on: "claim-only",
        detail: `${options.subject} claims the role ${options.role}, and this verifier requires an accreditation from an authority it named: none was presented`,
      };
    }
    return {
      ...base,
      status: "skipped",
      authority: null,
      judged_on: "claim-only",
      detail: `${options.subject} claims the role ${options.role}: a card is self-signed, so the role is a claim and this verifier configured no authority to check it`,
    };
  }
  if (Object.keys(authorities).length === 0) {
    if (options.require === true) {
      return {
        ...base,
        status: "fail",
        authority: null,
        judged_on: "claim-only",
        detail: `an accreditation was presented and this verifier names no authority to check it against, and the policy requires one`,
      };
    }
    return {
      ...base,
      status: "skipped",
      authority: null,
      judged_on: "claim-only",
      detail: `an accreditation was presented and this verifier names no authority to check it against, so it establishes nothing here`,
    };
  }

  const problems: string[] = [];
  for (const credential of options.attestations) {
    let decoded: ReturnType<typeof decodeRoleAttestation>;
    try {
      decoded = decodeRoleAttestation(credential);
    } catch (error) {
      problems.push(error instanceof Error ? error.message : "the accreditation could not be read");
      continue;
    }
    const { claim, header } = decoded;
    if (header.typ !== ROLE_ATTESTATION_TYP) {
      problems.push(`the credential is a ${JSON.stringify(header.typ)}, not a ${ROLE_ATTESTATION_TYP}`);
      continue;
    }
    if (claim.sub !== options.subject) {
      problems.push(`the accreditation is about ${claim.sub}, and the role in question is ${options.subject}'s`);
      continue;
    }
    if (claim.role !== options.role) {
      problems.push(`the accreditation names the role ${claim.role}, and this layer requires ${options.role}`);
      continue;
    }
    const card = authorities[claim.iss];
    if (card === undefined) {
      problems.push(`${claim.iss} accredited this DID, and this verifier names no authority by that DID`);
      continue;
    }
    let keyId: { did: string; fragment: string };
    try {
      keyId = parseKeyId(typeof header.kid === "string" ? header.kid : "");
    } catch (error) {
      problems.push(`the accreditation's kid is unreadable: ${error instanceof Error ? error.message : "?"}`);
      continue;
    }
    if (keyId.did !== claim.iss) {
      problems.push("the accreditation names a key of another DID");
      continue;
    }
    const payload = cardPayload(card);
    const key = payload === null ? null : findKey(payload, keyId.fragment, { at: new Date(claim.at) });
    if (!key) {
      problems.push(`${keyId.fragment} is not a key ${claim.iss} held at ${claim.at}`);
      continue;
    }
    try {
      await compactVerify(credential, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    } catch {
      problems.push(`the accreditation does not verify against ${claim.iss}'s key`);
      continue;
    }
    if (claim.expires !== undefined && Date.parse(claim.expires) <= options.now.getTime()) {
      problems.push(`the accreditation lapsed at ${claim.expires}`);
      continue;
    }
    return {
      ...base,
      status: "pass",
      authority: claim.iss,
      judged_on: "accredited",
      detail: `${claim.iss} accredits ${options.subject} in the role ${options.role} since ${claim.at}${claim.expires ? `, until ${claim.expires}` : ""}`,
    };
  }

  const detail = `${options.subject}'s role ${options.role} was not accredited by any authority this verifier names: ${problems.join("; ")}`;
  return {
    ...base,
    status: options.require === true ? "fail" : "skipped",
    authority: null,
    judged_on: "claim-only",
    detail,
  };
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
