// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A schema change, the attestations that approved it, and the count a verifier can check (R-073, SPEC §12.65).
 *
 * The charter asks that a change to the passport schema or the API carry a 75% supermajority of a DAO. This
 * build cannot decide who the DAO is: a population is a membership list somebody maintains, and a protocol that
 * invented one would be naming the governors of somebody else's project. What it can do is make the count a
 * fact rather than a claim - a change that carries its approvals, each signed by the approver, and a verifier
 * that counts them against a population **it** names, so a proposer cannot choose the electorate any more than
 * it can choose the tally.
 *
 * **What is checked, and what is not.** Each attestation is a JWS by the approver's own key over the change's
 * hash, the population's DID and the population's size. The verifier supplies the population it recognises - the
 * membership list, not a number - and the key resolver, and refuses an attestation about another change, for
 * another population, with a size that does not match the list it was given, or from a DID the list does not
 * name. A count that takes a size and not a list is a count anybody outside the electorate can join: the size is
 * read from the list here, so a stranger's signature cannot stand in for a member's. What it still cannot check
 * is that the list is the right one: that is the DAO's record, and the row says so.
 *
 * **Why the change is hashed rather than quoted.** An attestation that carried the whole schema would be an
 * attestation about a document that could be edited afterwards in a way no signature covers. The hash is over
 * the canonical claims of the change, so an approver approves exactly one change and any later edit is a
 * different change with a different hash.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The change's `typ`, so a JWS for something else cannot be passed off as a schema change. */
export const SCHEMA_CHANGE_TYP = "seshat-schema-change+jws";

/** The attestation's `typ`: a different statement from the change it approves. */
export const SCHEMA_ATTESTATION_TYP = "seshat-schema-attestation+jws";

/** The supermajority the charter asks for, as a share. */
export const SUPERMAJORITY = 0.75;

/** A proposed change to the passport schema or the API. */
export interface SchemaChange {
  /** The schema version or API version this change would publish, e.g. `urn:seshat:schema:passport:v1.1`. */
  id: string;
  /** What it changes, in a sentence a reader can check against the diff. */
  summary: string;
  /** The sha3-256 of the new schema or interface document, so the approval is about a document and not a name. */
  document: string;
  /** The version it replaces, or null for the first. */
  previous: string | null;
  /** Who proposed it, as a DID. */
  proposer: string;
  /** When, RFC 3339. */
  proposed_at: string;
  /** The attestations that approved it, when it carries them. */
  approvals?: string[];
}

/** The hash an attestation is about: the change's claims, canonicalised, minus the approvals it carries. */
export function schemaChangeHash(change: SchemaChange): string {
  const { approvals: _approvals, ...claims } = change;
  if (typeof claims.id !== "string" || claims.id.length === 0) {
    throw new PassportError("a schema change has an id");
  }
  if (!/^[0-9a-f]{64}$/.test(claims.document)) {
    throw new PassportError(`a schema change names its document by sha3-256, got ${JSON.stringify(claims.document)}`);
  }
  return sha3_256Hex(canonicalize(claims));
}

/** A population a verifier names: the electorate, as far as this protocol is concerned. */
export interface Population {
  /** The DID of the body whose members these are. */
  did: string;
  /** Its name, for a report a person reads. */
  name: string;
  /** The members' DIDs, as the verifier recognises them. Its size is this list's length, and nobody outside it
   *  is counted: a population named by a number alone cannot tell a member from a stranger. */
  members: string[];
}

/** What an attestation states. */
export interface SchemaAttestationClaims {
  iss: string;
  change: string;
  population: { did: string; size: number };
  iat: string;
}

export interface AttestOptions {
  change: SchemaChange;
  population: Population;
  /** The approver's DID and key: an approval is the approver's own statement, not the proposer's. */
  approver: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Sign one approval of a change by one member of a named population. */
export async function attestSchemaChange(options: AttestOptions): Promise<string> {
  const claims: SchemaAttestationClaims = {
    iss: options.approver.did,
    change: schemaChangeHash(options.change),
    population: { did: options.population.did, size: options.population.members.length },
    iat: options.now.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: SCHEMA_ATTESTATION_TYP, kid: options.approver.keyId })
    .sign(options.approver.privateKeyJwk);
}

export interface CountOptions {
  change: SchemaChange;
  /** The population the verifier names. An attestation for another population is not counted. */
  population: Population;
  /** The key for an approver's `kid`, resolved by the caller. Never fetched here. */
  resolveKey: (approver: string, keyId: string) => Record<string, unknown> | null;
  /** The share required. Defaults to the charter's 75%. */
  threshold?: number;
}

export interface CountVerdict {
  /** Whether the change carries the required share. */
  met: boolean;
  /** Distinct approvers whose attestations verified and were about this change and this population. */
  count: number;
  population_size: number;
  /** The least number of approvers that meets the threshold, rounded up. */
  needed: number;
  threshold: number;
  /** Approvers counted, so a report can name them rather than a number. */
  approvers: string[];
  /** Attestations that were not counted, each with the reason. */
  refused: { attestation: string; reason: string }[];
}

/**
 * Count the attestations a change carries against a population the verifier names.
 *
 * One member, one vote: a second attestation from an approver already counted is refused rather than added, so
 * a proposer cannot reach a supermajority by signing the same approval twice. An attestation about another
 * change, for another population, with another population size, or by a DID the population does not name is
 * refused for that reason and named as such.
 */
export async function countAttestations(options: CountOptions): Promise<CountVerdict> {
  const threshold = options.threshold ?? SUPERMAJORITY;
  if (!(threshold > 0 && threshold <= 1)) {
    throw new PassportError(`a threshold is a share in (0, 1], got ${JSON.stringify(threshold)}`);
  }
  const size = options.population.members.length;
  if (size <= 0) {
    throw new PassportError(`a population has at least one member, got ${JSON.stringify(options.population.members)}`);
  }
  if (new Set(options.population.members).size !== size) {
    throw new PassportError(`a population names each of its members once, and ${JSON.stringify(options.population.members)} repeats one`);
  }
  const wanted = schemaChangeHash(options.change);
  const counted = new Map<string, string>();
  const refused: { attestation: string; reason: string }[] = [];

  for (const attestation of options.change.approvals ?? []) {
    const parts = attestation.split(".");
    if (parts.length !== 3) {
      refused.push({ attestation, reason: "not a compact JWS" });
      continue;
    }
    let header: { typ?: unknown; kid?: unknown };
    try {
      header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown; kid?: unknown };
    } catch {
      refused.push({ attestation, reason: "the header is not JSON" });
      continue;
    }
    if (header.typ !== SCHEMA_ATTESTATION_TYP) {
      refused.push({ attestation, reason: `the header says ${JSON.stringify(header.typ)}, not ${SCHEMA_ATTESTATION_TYP}` });
      continue;
    }
    if (typeof header.kid !== "string") {
      refused.push({ attestation, reason: "the attestation names no key" });
      continue;
    }
    let claims: SchemaAttestationClaims;
    try {
      claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as SchemaAttestationClaims;
    } catch {
      refused.push({ attestation, reason: "the payload is not JSON" });
      continue;
    }
    const key = options.resolveKey(claims.iss, header.kid);
    if (key === null) {
      refused.push({ attestation, reason: `no key is held for ${claims.iss}` });
      continue;
    }
    try {
      await compactVerify(attestation, key as never, { algorithms: ["EdDSA"] });
    } catch {
      refused.push({ attestation, reason: `the attestation does not verify against ${claims.iss}'s key` });
      continue;
    }
    if (claims.change !== wanted) {
      refused.push({ attestation, reason: `it attests ${claims.change}, and this change is ${wanted}` });
      continue;
    }
    if (claims.population.did !== options.population.did) {
      refused.push({ attestation, reason: `it names population ${claims.population.did}, and this verifier counts ${options.population.did}` });
      continue;
    }
    if (claims.population.size !== size) {
      refused.push({
        attestation,
        reason: `it was signed for a population of ${claims.population.size}, and this verifier names ${size}: a change cannot be approved by an electorate chosen after the vote`,
      });
      continue;
    }
    if (!options.population.members.includes(claims.iss)) {
      refused.push({
        attestation,
        reason: `${claims.iss} is not a member of ${options.population.did}, so its approval is not a member's`,
      });
      continue;
    }
    if (counted.has(claims.iss)) {
      refused.push({ attestation, reason: `${claims.iss} is already counted once` });
      continue;
    }
    counted.set(claims.iss, attestation);
  }

  const count = counted.size;
  const needed = Math.ceil(size * threshold);
  return {
    met: count >= needed,
    count,
    population_size: size,
    needed,
    threshold,
    approvers: [...counted.keys()].sort(),
    refused,
  };
}

/** Sign a change with the proposer's key, carrying the approvals it has so far. */
export async function issueSchemaChange(options: {
  change: SchemaChange;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
}): Promise<string> {
  if (options.signer.did !== options.change.proposer) {
    throw new PassportError(
      `a change is proposed by the DID that signs it, and ${options.signer.did} is signing for ${options.change.proposer}`,
    );
  }
  return await new CompactSign(new TextEncoder().encode(canonicalize(options.change)))
    .setProtectedHeader({ alg: "EdDSA", typ: SCHEMA_CHANGE_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

/**
 * Check a change that carries its approvals: the proposer's signature over it, and the count against a
 * population the verifier names.
 *
 * The two are separate answers and the verdict says which failed: a change that is properly signed and does not
 * carry the share is a change that was proposed and not approved, which is a different thing from a forged one.
 */
/**
 * The proposer's signature over the change, and nothing about the count.
 *
 * The split matters: a tree can check that a record's signature is real without holding the electorate, and it must,
 * because a record whose signature does not verify is not an approval of anything. The share is a separate question
 * and the publish path asks it with the population the verifier names.
 */
export async function verifySchemaChangeSignature(options: {
  jws: string;
  resolveKey: (approver: string, keyId: string) => Record<string, unknown> | null;
}): Promise<{ valid: boolean; change: SchemaChange | null; errors: string[] }> {
  const parts = options.jws.split(".");
  if (parts.length !== 3) return { valid: false, change: null, errors: ["the change is not a compact JWS"] };
  const header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown; kid?: unknown };
  if (header.typ !== SCHEMA_CHANGE_TYP) {
    return { valid: false, change: null, errors: [`the header says ${JSON.stringify(header.typ)}, not ${SCHEMA_CHANGE_TYP}`] };
  }
  const change = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as SchemaChange;
  const key = typeof header.kid === "string" ? options.resolveKey(change.proposer, header.kid) : null;
  if (key === null) {
    return { valid: false, change, errors: [`no key is held for ${change.proposer}`] };
  }
  try {
    await compactVerify(options.jws, key as never, { algorithms: ["EdDSA"] });
  } catch {
    return { valid: false, change, errors: [`the change does not verify against ${change.proposer}'s key`] };
  }
  return { valid: true, change, errors: [] };
}

export async function verifySchemaChange(options: {
  jws: string;
  population: Population;
  resolveKey: (approver: string, keyId: string) => Record<string, unknown> | null;
  threshold?: number;
}): Promise<{ valid: boolean; change: SchemaChange | null; count: CountVerdict | null; errors: string[] }> {
  const signature = await verifySchemaChangeSignature({ jws: options.jws, resolveKey: options.resolveKey });
  const change = signature.change;
  if (!signature.valid || change === null) {
    return { valid: false, change, count: null, errors: signature.errors };
  }
  const count = await countAttestations({ change, population: options.population, resolveKey: options.resolveKey, ...(options.threshold === undefined ? {} : { threshold: options.threshold }) });
  const errors = count.met ? [] : [`${count.count} of ${count.population_size} approved it, and ${count.needed} are needed`];
  return { valid: count.met, change, count, errors };
}
