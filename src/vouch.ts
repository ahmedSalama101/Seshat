// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Issuer vouches: the difference between an issuer being known and being attested.
 *
 * Registration is open and free, so a registry that has an issuer on file says only that the DID
 * exists (level `known`). A vouch is a signed statement by a named, registered party that it
 * checked this issuer and stands behind it (`attested`). Whether the verifier cares about that
 * party is the verifier's own decision, from its own list (`accepted`): there is no global root.
 *
 * A vouch is a record, so it does not expire. A vouch for an issuer that is later revoked or
 * deactivated is a strike against the voucher, permanently, and a voucher with a strike does not
 * count as attesting anyone (SPEC 14.5).
 */

import { CompactSign, compactVerify } from "jose";
import { isDidPangea, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didpangea.js";
import { findKey } from "./identity.js";
import { decodeCredentialHeader } from "./issue.js";
import { signingKey } from "./keys.js";
import { verifyRegistryCard } from "./registry-card.js";
import { isDateSeconds } from "./time.js";
import type { AgentIdentity } from "./types.js";
import { canonicalize } from "./canonical.js";

export const ISSUER_VOUCH_TYPE = "oap-issuer-vouch";

export interface VouchStatement {
  typ: typeof ISSUER_VOUCH_TYPE;
  /** The voucher. */
  iss: string;
  /** The issuer being vouched for. */
  sub: string;
  role: string | null;
  iat: number;
}

export async function issueIssuerVouch(options: {
  voucher: AgentIdentity;
  subjectDid: string;
  role?: string | null;
  now?: Date;
}): Promise<string> {
  const statement: VouchStatement = {
    typ: ISSUER_VOUCH_TYPE,
    iss: options.voucher.did,
    sub: options.subjectDid,
    role: options.role ?? null,
    iat: Math.floor((options.now ?? new Date()).getTime() / 1000),
  };
  const key = await signingKey(options.voucher.keys.verification);
  return await new CompactSign(new TextEncoder().encode(canonicalize(statement)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.voucher.did, options.voucher.keys.verification.keyId),
    })
    .sign(key);
}

export interface VouchVerdict {
  valid: boolean;
  voucher: string | null;
  subject: string | null;
  role: string | null;
  errors: string[];
}

/** Check a vouch against the voucher's own card. Total: every input gets a verdict. */
export async function verifyIssuerVouch(options: {
  vouch: string;
  voucherCard: string;
}): Promise<VouchVerdict> {
  const errors: string[] = [];
  const verdict: VouchVerdict = { valid: false, voucher: null, subject: null, role: null, errors };
  try {
    const parts = typeof options.vouch === "string" ? options.vouch.split(".") : [];
    if (parts.length !== 3) {
      errors.push("a vouch is a compact JWS");
      return verdict;
    }
    const statement = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as VouchStatement;
    if (statement === null || typeof statement !== "object") {
      errors.push("the vouch payload is not an object");
      return verdict;
    }
    verdict.voucher = typeof statement.iss === "string" ? statement.iss : null;
    verdict.subject = typeof statement.sub === "string" ? statement.sub : null;
    verdict.role = typeof statement.role === "string" ? statement.role : null;
    if (statement.typ !== ISSUER_VOUCH_TYPE) errors.push(`this is not an ${ISSUER_VOUCH_TYPE}`);
    if (!isDidPangea(statement.iss) || !isDidPangea(statement.sub)) errors.push("voucher and subject must be did:pangea identifiers");
    if (statement.iss === statement.sub) errors.push("a DID cannot vouch for itself: that is a claim, not a vouch");
    if (!isDateSeconds(statement.iat)) errors.push("the vouch has no usable iat");
    if (errors.length > 0) return verdict;

    const header = decodeCredentialHeader(options.vouch);
    const card = await verifyRegistryCard(options.voucherCard, statement.iss);
    if (!card.valid || card.card === null) {
      errors.push(`the voucher's card does not verify: ${card.errors.join("; ")}`);
      return verdict;
    }
    const { did, fragment } = parseKeyId(String(header.kid));
    if (did !== statement.iss) {
      errors.push(`the vouch is signed by a key of ${did}, not ${statement.iss}`);
      return verdict;
    }
    const record = findKey(card.card.payload, fragment, { at: new Date(statement.iat * 1000) });
    if (!record) {
      errors.push(`key ${fragment} was not a live key of the voucher when it signed`);
      return verdict;
    }
    await compactVerify(options.vouch, publicJwkFromMultibase(record.public_key_multibase));
    verdict.valid = true;
  } catch (error) {
    errors.push(`the vouch could not be read (${error instanceof Error ? error.name : "error"})`);
  }
  return verdict;
}

/** What the vouch book needs from a registry store. */
export interface VouchSource {
  registryDid: string;
  logEntries(): { type: string; did: string; voucher?: string; role?: string; vouch?: string; at: string }[];
  get(did: string): { revoked: boolean; deactivated: boolean } | null;
}

export interface VouchRecord {
  /** The signed vouch, when the registry kept it: what a verifier needs to check it itself. */
  vouch?: string | null;
  voucher: string;
  subject: string;
  role: string | null;
  at: string;
}

/**
 * Every vouch this registry has recorded, and what each voucher's standing is.
 *
 * Read from the log, so a vouch is permanent and anyone with the log can recompute this. A strike
 * is a vouch for a subject that is now revoked or deactivated; it is never cleared, and a voucher
 * with one strike stops counting as attesting anybody.
 */
export function vouchBook(source: VouchSource): {
  vouches: VouchRecord[];
  given(voucher: string): number;
  strikes(voucher: string): number;
  /** The vouchers whose word counts for `subject`: registered, in good standing, struck never. */
  attestersOf(subject: string): string[];
  attestedSubjects(): Set<string>;
} {
  const vouches: VouchRecord[] = source
    .logEntries()
    .filter((entry) => entry.type === "vouch" && typeof entry.voucher === "string")
    .map((entry) => ({
      voucher: entry.voucher as string,
      subject: entry.did,
      role: entry.role ?? null,
      at: entry.at,
      vouch: typeof entry.vouch === "string" ? entry.vouch : null,
    }));
  const gone = (did: string): boolean => {
    const record = source.get(did);
    return record !== null && (record.revoked || record.deactivated);
  };
  const given = (voucher: string): number => vouches.filter((v) => v.voucher === voucher).length;
  const strikes = (voucher: string): number =>
    vouches.filter((v) => v.voucher === voucher && gone(v.subject)).length;
  const standing = (voucher: string): boolean => {
    if (voucher === source.registryDid) return true;
    const record = source.get(voucher);
    return record !== null && !record.revoked && !record.deactivated && strikes(voucher) === 0;
  };
  const attestersOf = (subject: string): string[] =>
    [...new Set(vouches.filter((v) => v.subject === subject && !gone(subject) && standing(v.voucher)).map((v) => v.voucher))];
  const attestedSubjects = (): Set<string> =>
    new Set(vouches.map((v) => v.subject).filter((subject) => attestersOf(subject).length > 0));
  return { vouches, given, strikes, attestersOf, attestedSubjects };
}

/** The three levels, as words a verdict carries. The verifier's list decides `accepted`, not the registry. */
export type IssuerLevel = "unknown" | "known" | "attested" | "accepted";

export function levelOf(known: boolean, attestedBy: string[], accepted: ReadonlySet<string>): IssuerLevel {
  if (!known) return "unknown";
  if (attestedBy.some((did) => accepted.has(did))) return "accepted";
  return attestedBy.length > 0 ? "attested" : "known";
}
