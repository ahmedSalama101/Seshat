// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Selective disclosure (Seshat v0.4, Phase 4): "a gold-tier client completed work for me",
 * without naming the client.
 *
 * The mechanism, stated plainly, because the choice matters more than the code:
 *
 *   A **tier authority** — a party the verifier already trusts, and in the finished system
 *   the registry — signs a credential that says *this worker* was attested by *a client at
 *   this tier*, and identifies the client only by a commitment: a hash over the client DID,
 *   the worker DID and a nonce the client keeps. The verifier sees the tier, the worker and
 *   the authority's signature. It does not see the client.
 *
 * Why this and not a zero-knowledge proof: proving "I hold a signature from some member of
 * this set" without revealing which member needs either a BBS+/CL signature scheme or a ring
 * signature over the same curve, and this repository has one dependency (`jose`) and no
 * group arithmetic. A commitment plus an authority that already knows the answer gets the
 * same verifier experience — tier without identity — with primitives that are already here,
 * and it costs exactly what it looks like it costs: the authority must be trusted, and it
 * must know the client.
 *
 * What it does not protect is in §"limits" of docs/SPEC.md §14, and repeated in the code
 * below where it matters: the authority can lie, the commitment links a client to a worker
 * across attestations (deliberately, so repeat clients can be counted), and metadata —
 * timing, the worker's identity, the number of credentials — is not hidden at all.
 */

import { isDateSeconds, isoOrNull, isoText } from "./time.js";
import { randomBytes } from "node:crypto";
import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { signingKey } from "./keys.js";
import { decodeCredentialHeader, decodeLayerCredential, PassportError } from "./issue.js";
import { findKey, instantOf } from "./identity.js";
import { verifyRegistryCard } from "./registry-card.js";
import {
  checkStatusEntry,
  statusEntry,
  type StatusListEntry,
  type StatusListFetcher,
  type StatusListVerdict,
} from "./statuslist.js";
import { VC_CONTEXT, type AgentKeyPair, type C1CoreIdentity, type IsoDateTime } from "./types.js";
import { verifyCompletionAttestation } from "./work.js";
import type { CheckResult } from "./verify.js";

export const TIER_CREDENTIAL_TYPE = "SeshatTierCredential";

/** Tiers, lowest first. A credential satisfies a requirement at or below its own tier. */
export const TIER_LEVELS = ["bronze", "silver", "gold", "platinum"] as const;
export type Tier = (typeof TIER_LEVELS)[number];

export const DEFAULT_TIER_VALIDITY_SECONDS = 90 * 24 * 60 * 60;

export function tierRank(tier: string): number {
  const index = (TIER_LEVELS as readonly string[]).indexOf(tier);
  if (index === -1) throw new PassportError(`unknown tier ${JSON.stringify(tier)}; expected one of ${TIER_LEVELS.join(", ")}`);
  return index;
}

/** A fresh nonce for a client commitment. 32 bytes, base64url. */
/** Whether a nonce is the shape this scheme requires: 32 random bytes, base64url. */
export function isStrongNonce(nonce: unknown): boolean {
  if (typeof nonce !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(nonce)) return false;
  let bytes: Buffer;
  try {
    bytes = Buffer.from(nonce, "base64url");
  } catch {
    return false;
  }
  if (bytes.length !== 32) return false;
  // A shape check cannot prove entropy, but it can refuse the degenerate cases a caller reaches
  // for: all zeros, a repeated byte, a counter padded out to 32 bytes. Eight distinct values is a
  // floor, not a measurement.
  return new Set(bytes).size >= 8;
}

export function newCommitmentNonce(): string {
  return randomBytes(32).toString("base64url");
}

/** The commitment version this build writes. See `tierCommitment`. */
export const TIER_COMMITMENT_VERSION = "seshat-tier-v2";

/**
 * The v1 commitment, and it is **deprecated**: it binds the client, the worker and the nonce, and
 * nothing else, so the same (client, worker, nonce) under two authorities produces the same value
 * and the two credentials can be joined. Kept because a credential issued under it still has to be
 * checkable; new credentials carry `seshat.commitment_version` and use `tierCommitment`.
 *
 * `sha3-256("seshat:tier:" || client || ":" || worker || ":" || nonce)`. The nonce keeps the
 * commitment from being a lookup table over a small set of known client DIDs, which is what
 * an unsalted hash would be.
 */
export function clientCommitment(clientDid: string, workerDid: string, nonce: string): string {
  if (!isDidSeshat(clientDid) || !isDidSeshat(workerDid)) {
    throw new PassportError("a commitment needs two did:seshat identifiers");
  }
  if (typeof nonce !== "string" || nonce.length < 16) {
    throw new PassportError("a commitment nonce must be at least 16 characters");
  }
  return sha3_256Hex(`seshat:tier:${clientDid}:${workerDid}:${nonce}`);
}

/**
 * The v2 commitment: the authority and the tier are part of the input.
 *
 * `sha3-256("seshat:tier:v2:" || authority || ":" || tier || ":" || client || ":" || worker || ":" ||
 * nonce)`. Two authorities that see the same client and worker with the same nonce now produce
 * different commitments, so a rule nobody could enforce ("never reuse a nonce across authorities")
 * is no longer what the privacy rests on. What it costs: the same client and worker are no longer
 * recognisable across two authorities, so cross-authority repeat counting is gone.
 */
export function tierCommitment(input: {
  authorityDid: string;
  tier: Tier;
  clientDid: string;
  workerDid: string;
  nonce: string;
}): string {
  if (!isDidSeshat(input.authorityDid)) throw new PassportError("a tier commitment needs the authority's did:seshat identifier");
  tierRank(input.tier);
  if (!isStrongNonce(input.nonce)) {
    throw new PassportError("a tier commitment needs a nonce of 32 random bytes, base64url");
  }
  if (!isDidSeshat(input.clientDid) || !isDidSeshat(input.workerDid)) {
    throw new PassportError("a commitment needs two did:seshat identifiers");
  }
  return sha3_256Hex(
    `seshat:tier:v2:${input.authorityDid}:${input.tier}:${input.clientDid}:${input.workerDid}:${input.nonce}`,
  );
}

/** Check a revealed v2 commitment. The verifier needs the nonce, and it already has the rest. */
export function verifyTierCommitment(input: {
  commitment: string;
  authorityDid: string;
  tier: Tier;
  clientDid: string;
  workerDid: string;
  nonce: string;
}): boolean {
  try {
    return tierCommitment(input) === input.commitment;
  } catch {
    return false;
  }
}

/** Check a revealed commitment: what the client shows to prove it was the one behind it. */
export function verifyCommitment(input: {
  commitment: string;
  clientDid: string;
  workerDid: string;
  nonce: string;
}): boolean {
  try {
    return clientCommitment(input.clientDid, input.workerDid, input.nonce) === input.commitment;
  } catch {
    return false;
  }
}

export interface TierCredentialPayload {
  iss: string;
  sub: string;
  jti: string;
  nbf: number;
  iat: number;
  exp: number;
  seshat: {
    type: string[];
    context: string[];
    /** The tier the authority assigns to the client behind the commitment. */
    tier: Tier;
    /** What the verifier may see: no DID of the client appears anywhere in this credential. */
    client_commitment: string;
    /**
     * Which derivation `client_commitment` uses. `seshat-tier-v2` binds the authority and the tier as
     * well as the client, the worker and the nonce. Absent means the deprecated v1, which does not.
     */
    commitment_version?: string;
    /**
     * The completion this credential rests on, as a salted commitment. The plain attestation id is
     * never written: an attestation names the client in `iss`, so pointing at one by id publishes
     * the client the commitment exists to hide (SECURITY-REVIEW-PRIVACY-DOS 5).
     */
    attestation_commitment?: string;
    /**
     * Legacy: the plain attestation id. Only written when the issuer asks for it by name, and a
     * credential carrying one names the client to anyone holding the worker's passport.
     */
    attestation_id?: string | null;
    /** Free-form label the authority wants to publish, e.g. the tier scheme's name. */
    tier_scheme: string;
  };
  /**
   * Where the authority can withdraw this credential later. The index is this credential's own,
   * written here at issuance: a verifier reads it from here and never infers one, because an
   * index inferred from anything else is a guess about which bit revokes this credential
   * (SECURITY-REVIEW-DOCS 7).
   */
  credentialStatus?: StatusListEntry | null;
}

export interface IssueTierCredentialOptions {
  /** The authority that vouches for the client's tier. Its key signs; its DID is public. */
  authorityDid: string;
  authorityKey: AgentKeyPair;
  workerDid: string;
  /** The client. It is hashed into the commitment and never written into the credential. */
  clientDid: string;
  tier: Tier;
  /** Keep this to prove later which client it was. Generated when omitted. */
  nonce?: string;
  /** Bind the tier credential to one completion attestation. */
  attestationId?: string | null;
  /**
   * Write the plain attestation id instead of a salted commitment. This publishes the client to
   * anyone holding the worker's passport, and it exists only so an operator can make that trade
   * deliberately.
   */
  publishAttestationId?: boolean;
  tierScheme?: string;
  /**
   * Publish a `credentialStatus` entry so the authority can revoke this credential before it
   * expires. Both halves are the caller's: the list the authority maintains, and the index it
   * reserved for this credential. Without one, the credential is good until it expires and no
   * one can withdraw it.
   */
  statusList?: { listId: string; index: number };
  now?: Date;
  validForSeconds?: number;
  credentialId?: string;
}

export interface IssuedTierCredential {
  credential: string;
  /** The client's secret: whoever holds it can prove the commitment. */
  nonce: string;
  commitment: string;
}

/**
 * Issue a tier credential. The authority's key signs; the client's DID goes in as a hash.
 *
 * The nonce is returned to the caller because the client needs it later. It is not in the
 * credential, and losing it costs the client the ability to prove it was the client — not the
 * ability of the worker to use the credential.
 */
export async function issueTierCredential(
  options: IssueTierCredentialOptions,
): Promise<IssuedTierCredential> {
  if (options.authorityKey.role !== "verification") {
    throw new PassportError(
      `a tier credential must be signed with a verification key, got a ${options.authorityKey.role} key`,
    );
  }
  if (!isDidSeshat(options.authorityDid)) throw new PassportError("the tier authority must be a did:seshat identifier");
  if (!isDidSeshat(options.workerDid)) throw new PassportError("the worker must be a did:seshat identifier");
  tierRank(options.tier);

  // A caller-supplied nonce is a salt, and a weak one makes the commitment a lookup table over a
  // small set of client DIDs: the whole privacy property rests on it being unguessable. 32 random
  // bytes, base64url, is the only shape accepted; anything else is refused rather than quietly
  // weakening the commitment (SECURITY-REVIEW-CRYPTO-STATE 10).
  if (options.nonce !== undefined && !isStrongNonce(options.nonce)) {
    throw new PassportError(
      "a caller-supplied nonce must be 32 random bytes, base64url-encoded (43 characters): a weak nonce turns the client commitment into a lookup table",
    );
  }
  const nonce = options.nonce ?? newCommitmentNonce();
  const commitment = tierCommitment({
    authorityDid: options.authorityDid,
    tier: options.tier,
    clientDid: options.clientDid,
    workerDid: options.workerDid,
    nonce,
  });
  const now = options.now ?? new Date();
  const iat = Math.floor(now.getTime() / 1000);

  const payload: TierCredentialPayload = {
    iss: options.authorityDid,
    sub: options.workerDid,
    jti: options.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
    nbf: iat,
    iat,
    exp: iat + (options.validForSeconds ?? DEFAULT_TIER_VALIDITY_SECONDS),
    seshat: {
      type: ["VerifiableCredential", TIER_CREDENTIAL_TYPE],
      context: [VC_CONTEXT],
      tier: options.tier,
      client_commitment: commitment,
      commitment_version: TIER_COMMITMENT_VERSION,
      ...(options.attestationId
        ? options.publishAttestationId
          ? { attestation_id: options.attestationId }
          : { attestation_commitment: attestationCommitment(options.attestationId, nonce) }
        : { attestation_id: null }),
      tier_scheme: options.tierScheme ?? "seshat-tiers-v1",
    },
    ...(options.statusList
      ? { credentialStatus: statusEntry(options.statusList.listId, options.statusList.index) }
      : {}),
  };

  const key = await signingKey(options.authorityKey);
  const credential = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.authorityDid, options.authorityKey.keyId),
    })
    .sign(key);
  return { credential, nonce, commitment };
}

/** The salted pointer a tier credential carries to the completion it rests on. */
export function attestationCommitment(attestationId: string, nonce: string): string {
  return sha3_256Hex(`seshat:tier:attestation:${attestationId}:${nonce}`);
}

export function decodeTierCredential(credential: string): TierCredentialPayload {
  const parts = credential.split(".");
  if (parts.length !== 3) throw new PassportError("tier credential is not a compact JWS");
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("tier credential payload is not valid base64url JSON");
  }
  if (payload === null || typeof payload !== "object") throw new PassportError("tier credential payload is not an object");
  return payload as TierCredentialPayload;
}

export interface TierVerdict {
  valid: boolean;
  /** The tier the verifier may rely on, or null when the credential did not verify. */
  tier: Tier | null;
  authority: string | null;
  subject: string | null;
  commitment: string | null;
  attestationId: string | null;
  /** The salted pointer, when the credential carries one instead of a plain id. */
  attestationCommitment: string | null;
  /** Which commitment derivation the credential's `client_commitment` uses. */
  commitmentVersion: string;
  issuedAt: string | null;
  expiresAt: string | null;
  checks: CheckResult[];
  errors: string[];
  /**
   * Who the verifier can say the authority is. `role-attested` means the verifier held the
   * authority's card from a source it chose; `peer-attested` means the card came with the
   * credential, so it proves the key and nothing about the party (SPEC 7.1, 13.3).
   */
  authorityLevel: "peer-attested" | "role-attested";
  /** The status entry the credential itself declares, or null when it declares none. */
  credentialStatus: StatusListEntry | null;
}

export interface VerifyTierCredentialOptions {
  credential: string;
  /** DID -> C1 credential, so the authority's key resolves offline. Presenter-supplied: it proves the key, not the party. */
  ctx: { cards: Record<string, string>; presenterCards?: Set<string> };
  /**
   * DID -> C1 credential from a source the verifier chose (its own configuration, a registry
   * record). Only a card from here can make the authority `role-attested`, and only then does a
   * `requiredTier` mean anything: a self-made authority's card is as valid as a real one.
   */
  trustedCards?: Record<string, string>;
  /** The worker this credential must be about. */
  expectedSubject?: string;
  /** The tier the verifier requires. A higher tier satisfies it; a lower one does not. */
  requiredTier?: Tier;
  /** When the verifier also holds the completion attestation, its id is checked against this. */
  expectedAttestationId?: string;
  /**
   * The completion attestation this credential is supposed to rest on, as the verifier received
   * it. Required whenever the verifier requires a tier, unless it sets `requireAttestation` to
   * false and says so: without it, "vouched for by a platinum client" costs the authority one
   * signature and no work at all (SECURITY-REVIEW-ECONOMIC 5, 6).
   */
  attestation?: string;
  /** Set false to accept a tier credential that names no completion. The verdict records that. */
  requireAttestation?: boolean;
  /**
   * The client's nonce, when the verifier has it. A credential binds its completion by a salted
   * commitment, so checking which completion that is needs the nonce the commitment was made with.
   */
  nonce?: string;
  /**
   * How the verifier reaches a status list. A tier credential that declares one is checked
   * against it, and one that declares one while the verifier has no fetcher fails rather than
   * passing unexamined: a revocation nobody could check is not a clean credential (SPEC 9.1).
   */
  statusFetcher?: StatusListFetcher;
  /** Accept a declared status entry the verifier cannot check, and say so in the verdict. */
  allowUncheckedRevocation?: boolean;
  /** This verifier's freshness policy for a status list, in seconds. */
  maxStatusListAgeSeconds?: number;
  /** Lists already fetched and verified during this verification, keyed by list id. */
  statusCache?: Map<string, StatusListVerdict>;
  /** The highest serial this verifier has seen from each list issuer, keyed by issuer DID. */
  seenListSerials?: Map<string, number>;
  now?: Date;
  clockSkewSeconds?: number;
}

/**
 * Verify a tier credential. The client's identity is never an input and never an output: the
 * verifier learns the tier, the worker, and which authority vouched.
 */
export async function verifyTierCredential(options: VerifyTierCredentialOptions): Promise<TierVerdict> {
  try {
    return await verifyTierCredentialUnguarded(options);
  } catch (error) {
    // Total by contract, like the passport and the DID document: a credential shaped in a way no
    // check expected is a refusal that names the class of error (SECURITY-REVIEW-FUZZ 7).
    return {
      valid: false,
      tier: null,
      authority: null,
      subject: null,
      commitment: null,
      attestationId: null,
      attestationCommitment: null,
      commitmentVersion: "seshat-tier-v1",
      issuedAt: null,
      expiresAt: null,
      authorityLevel: "peer-attested",
      credentialStatus: null,
      checks: [],
      errors: [`the verifier could not read this tier credential (${error instanceof Error ? error.name : "error"})`],
    };
  }
}

async function verifyTierCredentialUnguarded(options: VerifyTierCredentialOptions): Promise<TierVerdict> {
  const now = options.now ?? new Date();
  const skew = options.clockSkewSeconds ?? 60;
  const verdict: TierVerdict = {
    valid: false,
    tier: null,
    authority: null,
    subject: null,
    commitment: null,
    attestationId: null,
    attestationCommitment: null,
    commitmentVersion: "seshat-tier-v1",
    issuedAt: null,
    expiresAt: null,
    checks: [],
    errors: [],
    authorityLevel: "peer-attested",
    credentialStatus: null,
  };
  const pass = (id: string, detail: string) => verdict.checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    verdict.checks.push({ id, status: "fail", detail });
    verdict.errors.push(`${id}: ${detail}`);
  };

  let payload: TierCredentialPayload;
  let header: Record<string, unknown>;
  try {
    payload = decodeTierCredential(options.credential);
    header = decodeCredentialHeader(options.credential);
  } catch (error) {
    fail("format", error instanceof Error ? error.message : "unreadable tier credential");
    return verdict;
  }

  verdict.authority = typeof payload.iss === "string" ? payload.iss : null;
  verdict.subject = typeof payload.sub === "string" ? payload.sub : null;
  verdict.commitment = typeof payload.seshat?.client_commitment === "string" ? payload.seshat.client_commitment : null;
  verdict.attestationId = typeof payload.seshat?.attestation_id === "string" ? payload.seshat.attestation_id : null;
  verdict.commitmentVersion =
    typeof payload.seshat?.commitment_version === "string" ? payload.seshat.commitment_version : "seshat-tier-v1";
  verdict.attestationCommitment =
    typeof payload.seshat?.attestation_commitment === "string" ? payload.seshat.attestation_commitment : null;
  verdict.credentialStatus = payload.credentialStatus ?? null;
  verdict.issuedAt = isoOrNull(payload.iat);
  verdict.expiresAt = isoOrNull(payload.exp);

  if (header.alg !== "EdDSA" || typeof header.kid !== "string") {
    fail("format", "tier credential must be a compact JWS with alg=EdDSA and a kid");
    return verdict;
  }
  const types = Array.isArray(payload.seshat?.type) ? payload.seshat.type : [];
  if (!types.includes(TIER_CREDENTIAL_TYPE)) fail("credential-type", `seshat.type must include ${TIER_CREDENTIAL_TYPE}`);
  if (!isDidSeshat(payload.iss)) return { ...verdict, errors: [...verdict.errors, "authority must be a did:seshat identifier"] };

  const card = options.ctx.cards[payload.iss];
  if (!card) {
    fail("authority-key", `no C1 credential for ${payload.iss}, so its key cannot be resolved offline`);
    return verdict;
  }
  const verifiedCard = await verifyRegistryCard(card, payload.iss);
  if (!verifiedCard.valid || verifiedCard.card === null) {
    fail(
      "authority-key",
      `the card for ${payload.iss} does not verify, so the authority's key cannot be trusted: ${verifiedCard.errors.join("; ")}`,
    );
    return verdict;
  }
  try {
    const cardPayload = verifiedCard.card;
    const { did, fragment } = parseKeyId(header.kid as string);
    if (did !== payload.iss) {
      fail("authority-key", `kid names ${did} but the credential is issued by ${payload.iss}`);
      return verdict;
    }
    const record = findKey(cardPayload.payload, fragment, { at: instantOf(payload.iat) });
    if (!record) {
      fail("authority-key", `key ${fragment} is not in ${payload.iss}'s archive`);
      return verdict;
    }
    await compactVerify(options.credential, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
    pass("signature", `signed by the authority ${payload.iss}#${fragment}`);
  } catch (error) {
    fail("signature", `tier credential does not verify: ${error instanceof Error ? error.message : "?"}`);
    return verdict;
  }

  if (options.expectedSubject !== undefined && payload.sub !== options.expectedSubject) {
    fail("subject-binding", `credential is about ${payload.sub}, not ${options.expectedSubject}`);
  } else {
    pass("subject-binding", `about ${payload.sub}`);
  }

  // The card proves the key. Where the card came from is what says who the authority is, and it is
  // the same rule the layer report uses (SPEC 7.1): a card that travelled with the credential is
  // the presenter's word.
  const trustedCard = options.trustedCards?.[payload.iss as string];
  if (trustedCard !== undefined && trustedCard === card) {
    verdict.authorityLevel = "role-attested";
    pass("authority-card-source", `the verifier holds ${payload.iss}'s card from a source it chose`);
  } else if (trustedCard !== undefined) {
    fail(
      "authority-card-source",
      `the verifier's own card for ${payload.iss} is not the one presented, so the presented key is the presenter's claim`,
    );
  } else {
    verdict.checks.push({
      id: "authority-card-source",
      status: "skipped",
      detail: `the card for ${payload.iss} came with the credential, so this verifier cannot say who the authority is: a card for a DID the presenter owns verifies perfectly`,
    });
  }

  let tier: Tier | null = null;
  try {
    tierRank(payload.seshat?.tier ?? "");
    tier = payload.seshat.tier;
    verdict.tier = tier;
    pass("tier", `tier ${tier}`);
  } catch (error) {
    fail("tier", error instanceof Error ? error.message : "unknown tier");
  }

  if (options.requiredTier !== undefined && tier !== null && verdict.authorityLevel !== "role-attested") {
    fail(
      "tier-requirement",
      `${tier} is claimed but the authority is only peer-attested, so the claim rests on a card the presenter supplied: supply the authority's card from a source you chose to check it`,
    );
  } else if (options.requiredTier !== undefined && tier !== null) {
    if (tierRank(tier) >= tierRank(options.requiredTier)) {
      pass("tier-requirement", `${tier} satisfies the required ${options.requiredTier}`);
    } else {
      fail("tier-requirement", `${tier} does not satisfy the required ${options.requiredTier}`);
    }
  }

  if (typeof payload.seshat?.client_commitment !== "string" || payload.seshat.client_commitment.length !== 64) {
    fail("commitment", "the credential carries no client commitment");
  } else {
    pass("commitment", `client commitment ${payload.seshat.client_commitment.slice(0, 16)}… (the client is not named)`);
  }

  // The tier rests on a completion, or it rests on nothing. A verifier that requires a tier
  // requires the attestation behind it by default: that is what makes the credential cost work.
  const attestationRequired = options.requireAttestation ?? options.requiredTier !== undefined;
  if (!attestationRequired) {
    verdict.checks.push({
      id: "attestation-required",
      status: "skipped",
      detail: "this verifier does not require the tier credential to name the completion it rests on",
    });
  } else if (verdict.attestationId === null && verdict.attestationCommitment === null) {
    fail(
      "attestation-required",
      "the credential names no completion attestation, so it rests on nothing: a tier with no work behind it is one signature",
    );
  } else if (options.attestation === undefined) {
    fail(
      "attestation-required",
      `the credential names a completion but the verifier was not given it, so it cannot check that the work exists`,
    );
  } else {
    const attestation = await verifyCompletionAttestation({
      attestation: options.attestation,
      ctx: { cards: options.ctx.cards },
      ...(options.expectedSubject !== undefined ? { expectedSubject: options.expectedSubject } : {}),
      now,
      clockSkewSeconds: skew,
    });
    // A salted commitment is checked against the attestation and the client's nonce, so the
    // credential points at a completion without publishing which one to anyone else.
    const expected =
      verdict.attestationCommitment !== null && options.nonce !== undefined
        ? attestationCommitment(String(attestation.credentialId), options.nonce)
        : null;
    if (!attestation.valid) {
      fail("attestation-required", `the attestation behind this tier does not verify: ${attestation.errors.join("; ")}`);
    } else if (verdict.attestationCommitment !== null) {
      if (options.nonce === undefined) {
        fail(
          "attestation-required",
          "the credential binds its completion by a salted commitment, and the verifier has no nonce, so it cannot check which completion that is",
        );
      } else if (expected !== verdict.attestationCommitment) {
        fail(
          "attestation-required",
          "the attestation supplied is not the one this credential commits to",
        );
      } else if (attestation.subject !== payload.sub) {
        fail(
          "attestation-required",
          `the attestation is about ${String(attestation.subject)}, not about this credential's worker ${payload.sub}`,
        );
      } else {
        pass("attestation-required", "rests on a completion this verifier checked, about the same worker");
      }
    } else if (attestation.credentialId !== verdict.attestationId) {
      fail(
        "attestation-required",
        `the credential names ${verdict.attestationId}, but the attestation supplied is ${String(attestation.credentialId)}`,
      );
    } else if (attestation.subject !== payload.sub) {
      fail(
        "attestation-required",
        `the attestation is about ${String(attestation.subject)}, not about this credential's worker ${payload.sub}`,
      );
    } else {
      // A plain id works, and it is the one thing in this credential that names the client.
      verdict.checks.push({
        id: "attestation-identity",
        status: "skipped",
        detail: `this credential carries the plain attestation id ${verdict.attestationId}, so anyone holding the worker's passport can read the client off the attestation it names`,
      });
      pass("attestation-required", `rests on completion ${verdict.attestationId}, about the same worker`);
    }
  }

  if (options.expectedAttestationId !== undefined) {
    if (payload.seshat?.attestation_id !== options.expectedAttestationId) {
      fail(
        "attestation-binding",
        `credential backs ${String(payload.seshat?.attestation_id)}, not ${options.expectedAttestationId}`,
      );
    } else {
      pass("attestation-binding", `backs attestation ${options.expectedAttestationId}`);
    }
  }

  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (payload.iat !== undefined && !isDateSeconds(payload.iat)) {
    fail("validity-window", "tier credential iat is not a date a verifier can read");
  }
  if (!isDateSeconds(payload.exp) || !isDateSeconds(payload.nbf)) {
    fail("validity-window", "tier credential has no exp/nbf claims");
  } else if (nowSeconds > payload.exp + skew) {
    fail("validity-window", `tier credential expired at ${verdict.expiresAt}`);
  } else if (payload.nbf > nowSeconds + skew) {
    fail("validity-window", `tier credential is not valid until ${isoText(payload.nbf)}`);
  } else {
    pass("validity-window", `valid until ${verdict.expiresAt}`);
  }

  // Revocation, at verification time, the way a layer credential is checked: the entry is the one
  // this credential carries, and the list it names is fetched and verified by the caller's fetcher.
  // A tier credential that declares a list the verifier cannot reach fails rather than passing:
  // an unchecked revocation is not a clean credential.
  const status = verdict.credentialStatus;
  if (!status) {
    verdict.checks.push({
      id: "status-list",
      status: "skipped",
      detail: "the tier credential declares no status list, so nobody can revoke it before it expires",
    });
  } else if (!options.statusFetcher) {
    if (options.allowUncheckedRevocation) {
      verdict.checks.push({
        id: "status-list",
        status: "skipped",
        detail: `declares ${status.statusListCredential} but no fetcher was supplied; not checked (explicitly allowed)`,
      });
    } else {
      fail(
        "status-list",
        `the tier credential declares the status list ${status.statusListCredential}, but the verifier has no way to reach it: an unchecked tier credential is not a clean one`,
      );
    }
  } else {
    const result = await checkStatusEntry({
      entry: status,
      fetcher: options.statusFetcher,
      ctx: { cards: options.ctx.cards, ...(options.ctx.presenterCards ? { presenterCards: options.ctx.presenterCards } : {}) },
      // The publisher rule is the layer path's: a distinct publisher has to be named by the entry,
      // and its card has to come from a source this verifier chose, not from the presenter.
      issuerDid: payload.iss,
      // No `subjectDid`: the layer path refuses a list the subject signed about itself, because a
      // DID clearing its own bit is self-serving. Here the reverse holds. The authority withdrawing
      // its own statement is the mechanism itself, and the list it named is the list it chose when
      // it issued the credential.
      //
      // `homeRegistry` is the authority, which is the one comparison that matters: only the authority
      // that issued this credential may withdraw it. Without it a credential could name a list signed
      // by the worker itself, and the worker's bit would be the one that counts - the shape the layer
      // path refuses outright (SECURITY-REVIEW-2 N3).
      homeRegistry: payload.iss,
      now,
      clockSkewSeconds: skew,
      ...(options.maxStatusListAgeSeconds !== undefined
        ? { maxAgeSeconds: options.maxStatusListAgeSeconds }
        : {}),
      ...(options.statusCache ? { cache: options.statusCache } : {}),
      ...(options.seenListSerials ? { seenListSerials: options.seenListSerials } : {}),
    });
    if (result.state === "valid") pass("status-list", result.detail);
    else if (result.state === "unchecked") {
      verdict.checks.push({ id: "status-list", status: "skipped", detail: result.detail });
    } else fail("status-list", result.detail);
  }

  verdict.valid = verdict.checks.every((check) => check.status !== "fail");
  if (!verdict.valid) verdict.tier = null;
  return verdict;
}

/**
 * Everything the verifier may see about a tier credential, for a report. Deliberately built
 * from the fields above and never from the payload, so a client DID cannot leak by accident.
 */
export function describeTierVerdict(verdict: TierVerdict): string {
  if (!verdict.valid) return `tier credential INVALID: ${verdict.errors.join("; ")}`;
  const party =
    verdict.authorityLevel === "role-attested"
      ? `vouched by ${verdict.authority} (a party this verifier identified)`
      : `vouched by ${verdict.authority}, which this verifier cannot identify: its card came with the credential`;
  return `${verdict.tier} client (unnamed, commitment ${verdict.commitment?.slice(0, 12)}…), ${party}`;
}

/** The payload a verifier would see if it were careless enough to print the credential. */
export function tierCredentialLeaksClient(credential: string, clientDid: string): boolean {
  try {
    const payload = decodeTierCredential(credential);
    return canonicalize(payload).includes(clientDid);
  } catch {
    return false;
  }
}
