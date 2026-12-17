// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A quorum of signatures over a passport (KRS-006's `passport_signature`).
 *
 * The paper asks for a 3-of-5 threshold signature. This is not one, and the difference is worth
 * stating plainly rather than blurring: a threshold signature is one artifact that any k of n
 * parties can produce together without any of them being able to produce it alone, and it needs
 * group arithmetic (FROST over Ed25519, in practice) that this implementation does not have. Adding
 * that arithmetic means adding a cryptography library, and a reference implementation whose whole
 * claim is that a reader can check all of it is a poor place for one.
 *
 * What is here instead is a quorum of ordinary Ed25519 signatures: the same statement, signed
 * separately by each of at least k declared signers. It gives the property the paper is after - no
 * single party can vouch for a passport, and any three of five can - and it costs what it costs:
 * three signatures instead of one, and up to n verifications.
 *
 * The statement is about the assembly, not about the agent: this set of layer credentials, at this
 * passport hash, at this version, valid until this date. The agent's own keys never count toward the
 * quorum. A quorum the agent is part of would let the agent plus two friends vouch for anything, and
 * the point of the requirement is that a passport is not the agent's word alone.
 */

import { CompactSign, compactVerify, importJWK } from "jose";
import { canonicalize } from "./canonical.js";
import { parseKeyId, publicJwkFromMultibase } from "./didpangea.js";
import { decodeLayerCredential } from "./issue.js";
import type { AgentKeyPair, C1CoreIdentity, PassportEnvelope } from "./types.js";

export interface ThresholdPolicy {
  k: number;
  n: number;
  signers: string[];
}

export interface ThresholdShare {
  kid: string;
  jws: string;
}

export interface ThresholdVerdict {
  /** Whether at least k distinct declared signers signed this statement. */
  met: boolean;
  k: number;
  n: number;
  /** Distinct declared signers whose share verified. */
  counted: string[];
  /** Shares that arrived and were not counted, with the reason. */
  rejected: string[];
  statement: string;
  problems: string[];
}

/** The bytes every share signs: what the quorum is attesting, and nothing else. */
export function thresholdStatement(passport: PassportEnvelope): string {
  const meta = passport.passport_meta;
  return Buffer.from(
    canonicalize({
      oap_version: meta.oap_version,
      passport_hash: meta.passport_hash,
      valid_until: meta.valid_until,
    }),
    "utf8",
  ).toString("base64url");
}

/** One signer's share: an Ed25519 signature over the statement, naming the key that made it. */
export async function signThresholdShare(options: {
  statement: string;
  signerDid: string;
  key: AgentKeyPair;
  now?: Date;
}): Promise<ThresholdShare> {
  if (options.key.role !== "verification") {
    throw new Error(`a quorum share is signed with a verification key, got a ${options.key.role} key`);
  }
  const key = await importJWK(options.key.privateKeyJwk, "EdDSA");
  const jws = await new CompactSign(new TextEncoder().encode(options.statement))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "oap-threshold+jws",
      kid: `${options.signerDid}#${options.key.keyId}`,
    })
    .sign(key);
  return { kid: `${options.signerDid}#${options.key.keyId}`, jws };
}

/** The key a DID's card names, for checking a share offline. */
function cardKey(cards: Record<string, string>, did: string): string | null {
  const card = cards[did];
  if (typeof card !== "string") return null;
  try {
    const payload = decodeLayerCredential(card);
    const c1 = payload.layer as C1CoreIdentity;
    const key = c1?.cryptographic_keys?.verification_key?.public_key_multibase;
    return typeof key === "string" ? key : null;
  } catch {
    return null;
  }
}

/**
 * Count the quorum.
 *
 * A share counts once per signer: two shares from one DID are one signer, because otherwise a single
 * party could fill a 3-of-5 quorum on its own. A share from a DID the passport did not declare is
 * refused rather than counted, and so is one whose signature does not verify under the key its card
 * names - naming a DID is not what makes a share count.
 */
export async function verifyThresholdQuorum(
  passport: PassportEnvelope,
  options: { cards?: Record<string, string> } = {},
): Promise<ThresholdVerdict> {
  const problems: string[] = [];
  const statement = thresholdStatement(passport);
  const policy = passport.passport_meta.threshold ?? null;
  const signature = passport.passport_signature ?? null;
  const declared = policy?.signers ?? [];
  const k = policy?.k ?? 0;
  const n = policy?.n ?? declared.length;

  const verdict: ThresholdVerdict = { met: false, k, n, counted: [], rejected: [], statement, problems };

  if (policy === null && signature === null) {
    problems.push("no quorum signature: this passport is attested per layer only");
    return verdict;
  }
  if (policy === null) {
    problems.push("a passport_signature is present but passport_meta.threshold does not say who the signers are");
    return verdict;
  }
  if (!Number.isInteger(k) || k < 1 || !Number.isInteger(n) || n < k) {
    problems.push(`threshold is ${JSON.stringify({ k, n })}, which is not a quorum: k must be at least 1 and n at least k`);
    return verdict;
  }
  if (declared.length !== n) {
    problems.push(`threshold declares n=${n} but names ${declared.length} signer(s)`);
    return verdict;
  }
  if (new Set(declared).size !== declared.length) {
    problems.push("threshold names the same signer twice");
    return verdict;
  }
  if (signature === null) {
    problems.push(`no shares: 0 of ${k} required`);
    return verdict;
  }
  if (signature.statement !== statement) {
    problems.push("the shares sign a different statement than this passport's, so they attest some other passport");
    return verdict;
  }

  const cards = { ...(passport.issuers ?? {}), ...(options.cards ?? {}) };
  const subjectCard = passport.credentials.C1_core_identity;
  if (typeof subjectCard === "string") {
    try {
      const did = decodeLayerCredential(subjectCard).sub;
      if (typeof did === "string" && cards[did] === undefined) cards[did] = subjectCard;
    } catch {
      // A C1 that cannot be read is the passport's own failure, reported by its layer check.
    }
  }

  for (const share of signature.shares ?? []) {
    let did: string;
    try {
      ({ did } = parseKeyId(share.kid));
    } catch {
      verdict.rejected.push(`${share.kid}: kid is malformed`);
      continue;
    }
    if (!declared.includes(did)) {
      verdict.rejected.push(`${did}: not a declared signer`);
      continue;
    }
    if (verdict.counted.includes(did)) {
      verdict.rejected.push(`${did}: already counted, one signer is one share`);
      continue;
    }
    const multibase = cardKey(cards, did);
    if (multibase === null) {
      verdict.rejected.push(`${did}: no card for it, so its share cannot be checked offline`);
      continue;
    }
    try {
      const verified = await compactVerify(share.jws, publicJwkFromMultibase(multibase));
      const covered = new TextDecoder().decode(verified.payload);
      if (covered !== statement) {
        verdict.rejected.push(`${did}: the share does not cover this statement`);
        continue;
      }
      if (verified.protectedHeader.typ !== "oap-threshold+jws") {
        verdict.rejected.push(`${did}: the share is typed ${JSON.stringify(verified.protectedHeader.typ)} rather than "oap-threshold+jws"`);
        continue;
      }
    } catch {
      verdict.rejected.push(`${did}: the share does not verify under the key its card names`);
      continue;
    }
    verdict.counted.push(did);
  }

  verdict.met = verdict.counted.length >= k;
  if (!verdict.met) {
    problems.push(`${verdict.counted.length} of ${k} required signature(s): the quorum is not met`);
  }
  return verdict;
}
