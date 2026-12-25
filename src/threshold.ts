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
import { QUORUM_SCHEME_FROST, verifyQuorumSignature, type QuorumScheme } from "./frost.js";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, keyIdFor, multibaseToPublicKey, parseKeyId, publicJwkFromMultibase, publicKeyToMultibase } from "./didseshat.js";
import { decodeLayerCredential } from "./issue.js";
import { verifyRegistryCard } from "./registry-card.js";
import type { AgentKeyPair, FrostQuorumSignature, PassportEnvelope } from "./types.js";

/**
 * The threshold the paper fixes: `passport_signature: "{threshold-sig-3-of-5}"` in KRS-006 §4.1.
 *
 * It is a constant rather than a default that a configuration may overwrite. A quorum weaker than three signers
 * is not this threshold, and a group larger than five shares is not this group: configuration can narrow it -
 * requiring four or five of the five - and cannot widen it. What that refuses is a passport signed by two
 * parties calling itself a 3-of-5 threshold, which is the one thing the paper's sentence exists to prevent.
 */
export const PAPER_THRESHOLD = { k: 3, n: 5 } as const;

/**
 * Whether a threshold is the paper's or narrower than it.
 *
 * Returns the reason it is neither, in the paper's terms, or null when it is acceptable.
 */
export function paperThresholdProblem(policy: { k: number; n: number }): string | null {
  if (!Number.isInteger(policy.k) || !Number.isInteger(policy.n) || policy.k < 1 || policy.n < policy.k) {
    return `threshold is ${JSON.stringify({ k: policy.k, n: policy.n })}, which is not a quorum: k must be at least 1 and n at least k`;
  }
  if (policy.k < PAPER_THRESHOLD.k) {
    return `threshold is ${policy.k}-of-${policy.n}: KRS-006 §4.1 fixes passport_signature as a ${PAPER_THRESHOLD.k}-of-${PAPER_THRESHOLD.n} threshold, and ${policy.k} signers is weaker than the paper's ${PAPER_THRESHOLD.k}`;
  }
  if (policy.n > PAPER_THRESHOLD.n) {
    return `threshold is ${policy.k}-of-${policy.n}: the paper's group is ${PAPER_THRESHOLD.n} shares, and a group of ${policy.n} is a different body rather than a narrower one`;
  }
  return null;
}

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
  /** Whether the quorum was met: k distinct signers counted, or a FROST signature verified. */
  met: boolean;
  /**
   * Which path answered, and the word a report must print.
   *
   * `counted` proves who signed; `frost` proves only that the group key signed. A reader who is not
   * told which one they are holding will read a count into an anonymous threshold, so this is a
   * field rather than a sentence.
   */
  quorum_scheme: QuorumScheme;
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
      seshat_version: meta.seshat_version,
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
      typ: "seshat-threshold+jws",
      kid: `${options.signerDid}#${options.key.keyId}`,
    })
    .sign(key);
  return { kid: `${options.signerDid}#${options.key.keyId}`, jws };
}

/** The independently supplied C1 must verify and name this DID and its verification key. */
async function cardKey(card: string, did: string): Promise<{ kid: string; multibase: string } | null> {
  try {
    const result = await verifyRegistryCard(card, did);
    const c1 = result.card?.payload;
    const current = c1?.cryptographic_keys.verification_key.public_key_multibase;
    const key = c1?.key_archive.find((entry) => entry.role === "verification" &&
      entry.public_key_multibase === current && entry.active_until === null && entry.revoked_at === null);
    return !result.valid || !key ? null : { kid: keyIdFor(did, key.key_id), multibase: key.public_key_multibase };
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
  options: {
    /** Independently supplied signer cards, never cards from the passport. */
    cards?: Record<string, string>;
    /**
     * Group keys this verifier accepts, by multibase, with their retirement state.
     *
     * Configuration, not the passport: a group key belongs to a group of independent parties, and
     * one declared by the passport would attest nothing but itself. A retired key stays in the map
     * with its `retired_at`, so the answer can be "this key was retired" rather than "unknown key".
     */
    quorumGroups?: Record<string, QuorumGroupKey>;
  } = {},
): Promise<ThresholdVerdict> {
  const problems: string[] = [];
  const statement = thresholdStatement(passport);
  const policy = passport.passport_meta.threshold ?? null;
  const signature = passport.passport_signature ?? null;
  const declared = policy?.signers ?? [];
  const k = policy?.k ?? 0;
  const n = policy?.n ?? declared.length;

  const frost = signature !== null && isFrostSignature(signature);
  const verdict: ThresholdVerdict = { met: false, quorum_scheme: frost ? "frost" : "counted", k, n, counted: [], rejected: [], statement, problems };

  if (policy === null && signature === null) {
    problems.push("no quorum signature: this passport is attested per layer only");
    return verdict;
  }
  if (signature !== null && !frost && looksLikeThresholdSignature(signature)) {
    const named = (signature as { scheme?: unknown }).scheme;
    problems.push(
      `the envelope carries a threshold signature under scheme ${JSON.stringify(named)}, which this build does not know: it is not a set of shares, so it is not read as a weaker quorum either`,
    );
    return verdict;
  }
  if (policy === null && !frost) {
    problems.push("a passport_signature is present but passport_meta.threshold does not say who the signers are");
    return verdict;
  }

  // The structural checks belong to the threshold, not to one way of answering it: a declaration
  // that is not a quorum is not a quorum because a FROST signature arrived beside it. This runs
  // before the dispatch, so both paths are held to the same shape (finding 7).
  if (policy !== null) {
    if (!frost && (!Number.isInteger(k) || k < 1 || !Number.isInteger(n) || n < k)) {
      problems.push(`threshold is ${JSON.stringify({ k, n })}, which is not a quorum: k must be at least 1 and n at least k`);
      return verdict;
    }
    // The paper's threshold, enforced rather than configured: a declared counted quorum may be narrower than
    // 3-of-5 and never weaker. It is not applied on the FROST path: that scheme is this build's addition rather
    // than the paper's, its k and n are a property of the dealt key, and the declaration is checked against the
    // configured group key a few lines below, which is where a FROST threshold is actually decided.
    if (!frost) {
      const paper = paperThresholdProblem({ k, n });
      if (paper !== null) {
        problems.push(paper);
        return verdict;
      }
    }
    // The declared signer list belongs to the counted path. On the threshold scheme it is
    // informational - a FROST signature names nobody, and the participants are the group whose key
    // verified - so validating it there would make a field that decides nothing look like evidence.
    // Its k and n are still compared with the configured group key, which is where a FROST
    // threshold is decided.
    if (!frost) {
      if (declared.length !== n) {
        problems.push(`threshold declares n=${n} but names ${declared.length} signer(s)`);
        return verdict;
      }
      if (new Set(declared).size !== declared.length) {
        problems.push("threshold names the same signer twice");
        return verdict;
      }
    }
  }
  let subjectDid: string | null = null;
  try {
    const subject = decodeLayerCredential(passport.credentials.C1_core_identity ?? "").sub;
    if (isDidSeshat(subject)) subjectDid = subject;
  } catch {
    // A caller of the standalone verifier may not have validated the envelope yet.
  }
  if (subjectDid === null) {
    problems.push("the passport subject could not be identified; no quorum can be counted");
    return verdict;
  }
  if (!frost && declared.includes(subjectDid)) {
    problems.push(`${subjectDid}: the passport subject cannot be a quorum signer`);
    return verdict;
  }

  if (frost && signature !== null && isFrostSignature(signature)) {
    return verifyFrostQuorum({
      statement,
      signature,
      options,
      declared: policy === null ? null : { k, n },
      problems,
      verdict,
    });
  }
  if (signature === null) {
    problems.push(`no shares: 0 of ${k} required`);
    return verdict;
  }
  if (signature.statement !== statement) {
    problems.push("the shares sign a different statement than this passport's, so they attest some other passport");
    return verdict;
  }

  const checkedKeys = new Map<string, Awaited<ReturnType<typeof cardKey>>>();
  const acceptedJws = new Map<string, string>();
  for (const share of signature.shares ?? []) {
    let did: string;
    try {
      ({ did } = parseKeyId(share.kid));
    } catch {
      verdict.rejected.push(`${share.kid}: kid is malformed`);
      continue;
    }
    if (did === subjectDid) {
      verdict.rejected.push(`${did}: the passport subject cannot be a quorum signer`);
      if (!declared.includes(did)) problems.push(`${did}: the passport subject cannot be a quorum signer`);
      continue;
    }
    if (!declared.includes(did)) {
      verdict.rejected.push(`${did}: not a declared signer`);
      continue;
    }
    // An exact repeat needs no second signature check. A different share from a counted signer
    // still needs authentication: it can contradict the statement rather than merely duplicate it.
    if (acceptedJws.get(did) === share.jws) {
      verdict.rejected.push(`${did}: already counted, one signer is one share`);
      continue;
    }
    const card = options.cards?.[did];
    if (typeof card !== "string") {
      verdict.rejected.push(`${did}: no independently trusted card`);
      continue;
    }
    if (!checkedKeys.has(did)) checkedKeys.set(did, await cardKey(card, did));
    const key = checkedKeys.get(did) ?? null;
    if (key === null || key.kid !== share.kid) {
      verdict.rejected.push(`${did}: its trusted card does not verify or name the share's verification key`);
      continue;
    }
    try {
      const verified = await compactVerify(share.jws, publicJwkFromMultibase(key.multibase), { algorithms: ["EdDSA"] });
      if (verified.protectedHeader.kid !== share.kid) {
        verdict.rejected.push(`${did}: the protected key ID differs from the share's key ID`);
        continue;
      }
      if (verified.protectedHeader.typ !== "seshat-threshold+jws") {
        verdict.rejected.push(`${did}: the share is typed ${JSON.stringify(verified.protectedHeader.typ)} rather than "seshat-threshold+jws"`);
        continue;
      }
      const covered = new TextDecoder().decode(verified.payload);
      if (covered !== statement) {
        const contradiction = `${did}: an authenticated share signed a different statement`;
        verdict.rejected.push(contradiction);
        problems.push(contradiction);
        continue;
      }
    } catch {
      verdict.rejected.push(`${did}: the share does not verify under the key its card names`);
      continue;
    }
    if (acceptedJws.has(did)) {
      verdict.rejected.push(`${did}: already counted, one signer is one share`);
      continue;
    }
    acceptedJws.set(did, share.jws);
    verdict.counted.push(did);
  }

  verdict.met = problems.length === 0 && verdict.counted.length >= k;
  if (!verdict.met) {
    problems.push(`${verdict.counted.length} of ${k} required signature(s): the quorum is not met`);
  }
  return verdict;
}

/**
 * One accepted group key.
 *
 * `k` and `n` are configuration, not something the envelope says. `passport_meta.threshold` is
 * bearer-controlled and sits outside `passport_hash`, so reading the threshold from it let a FROST
 * envelope declare 5-of-5 while a 2-of-3 group signed, or declare nothing at all and be counted as a
 * quorum of zero. The group's threshold is a fact about the key and the ceremony that dealt it, so it
 * is configured beside the key by whoever accepts it.
 */
export interface QuorumGroupKey {
  /** How many shares the group's key material requires. Configured, never taken from the passport. */
  k: number;
  /** How many participants the group has. Configured, never taken from the passport. */
  n: number;
  /** When this key was retired, if it was. A retired key stays listed so the answer can say so. */
  retired_at?: string | null;
}

function isFrostSignature(signature: NonNullable<PassportEnvelope["passport_signature"]>): signature is FrostQuorumSignature {
  return (signature as { scheme?: unknown }).scheme === QUORUM_SCHEME_FROST;
}

/**
 * Whether an envelope is shaped like a threshold signature, whatever it calls itself.
 *
 * `scheme` sits outside anything signed: it is a plain member of the envelope, and no signature
 * covers it. Flipping it therefore used to be a downgrade - the FROST signature stopped being read
 * as one, the counted path found no shares, and the answer became "no quorum met" instead of "this
 * is a threshold signature nobody verified". A field no signature covers must not be able to change
 * what a reader is told, so a signature-shaped envelope under an unknown scheme is refused rather
 * than read as something weaker.
 */
function looksLikeThresholdSignature(signature: NonNullable<PassportEnvelope["passport_signature"]>): boolean {
  const candidate = signature as unknown as Record<string, unknown>;
  return "group_key" in candidate || ("signature" in candidate && !("shares" in candidate));
}

/**
 * The FROST path: one signature, one key, and no names to count.
 *
 * Everything a verifier can refuse is here: the statement it verifies is the one it computed from
 * the passport, the group key must be one it already accepts, a retired key is refused, and the
 * signature must verify. What it cannot do is look inside the signature, and it must not pretend to.
 */
function verifyFrostQuorum(options: {
  statement: string;
  signature: FrostQuorumSignature;
  options: { quorumGroups?: Record<string, QuorumGroupKey> };
  /** What the passport declares, used only to refuse a declaration that disagrees with the config. */
  declared: { k: number; n: number } | null;
  /** The structural problems already found, which the caller has decided are not fatal. */
  problems: string[];
  /** The verdict the caller started, so one shape of answer comes back either way. */
  verdict: ThresholdVerdict;
}): ThresholdVerdict {
  const { statement, signature } = options;
  const { problems, verdict } = options;
  verdict.quorum_scheme = "frost";
  if (signature.statement !== statement) {
    problems.push("the envelope signs a different statement than this passport's, so it attests some other passport");
    return verdict;
  }
  const group = options.options.quorumGroups?.[signature.group_key];
  if (group === undefined) {
    problems.push(`${signature.group_key}: not a group key this verifier accepts`);
    return verdict;
  }
  if (typeof group.retired_at === "string" && group.retired_at.length > 0) {
    problems.push(`${signature.group_key}: this group key was retired at ${group.retired_at}`);
    return verdict;
  }
  if (!Number.isInteger(group.k) || !Number.isInteger(group.n) || group.k < 1 || group.n < group.k) {
    problems.push(
      `${signature.group_key}: the configured threshold ${JSON.stringify({ k: group.k, n: group.n })} is not a quorum, so this key cannot be accepted`,
    );
    return verdict;
  }
  verdict.k = group.k;
  verdict.n = group.n;
  // A declaration that disagrees with the configuration is a failure rather than a note: the
  // envelope is claiming a threshold this verifier's key does not have, and one of the two is lying.
  if (options.declared !== null && (options.declared.k !== group.k || options.declared.n !== group.n)) {
    problems.push(
      `the passport declares a ${options.declared.k}-of-${options.declared.n} quorum, and ${signature.group_key} is configured as ${group.k}-of-${group.n}: a declared threshold that disagrees with the accepted key is a failure`,
    );
    return verdict;
  }
  let publicKey: Uint8Array;
  try {
    const decoded = multibaseToPublicKey(signature.group_key);
    if (decoded.role !== "verification") {
      problems.push(`${signature.group_key}: a group key is an Ed25519 key, not a ${decoded.role} key`);
      return verdict;
    }
    publicKey = decoded.raw;
  } catch (error) {
    problems.push(`${signature.group_key}: ${(error as Error).message}`);
    return verdict;
  }
  if (publicKeyToMultibase(publicKey, "verification") !== signature.group_key) {
    problems.push(`${signature.group_key}: the key does not round-trip, so it is not canonical`);
    return verdict;
  }
  if (!verifyQuorumSignature({ statement, signature: signature.signature, groupPublicKey: publicKey })) {
    problems.push("the signature does not verify under the group key");
    return verdict;
  }
  verdict.met = true;
  return verdict;
}
