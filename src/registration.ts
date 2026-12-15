// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Proof of possession for a registration (SECURITY-REVIEW §2).
 *
 * `POST /register` used to accept any self-consistent passport and replace whatever record the
 * DID already had, so anyone could take over any DID at any registry with material they
 * generated themselves: resolution then served the attacker's keys, the real holder's passport
 * stopped verifying, and every passport that DID ever issued broke with it.
 *
 * The fix is a signature over the registration, by a key that has a reason to authorise it:
 *
 *   - the **first** registration is signed by the key in the C1 it registers. That is all a
 *     `did:pangea` identifier can prove about itself — it commits to entropy, not to a key — so
 *     this proves possession of the key the record will name, and nothing more.
 *   - a **re-registration** must be signed by a key in the card the *existing* record holds. The
 *     holder can therefore replace its own registration (a key rotation is the normal case), and
 *     nobody else can, because nobody else has that key.
 *
 * The statement names the passport it authorises, by hash, so a signature cannot be lifted onto
 * a different passport, and it carries `iat` so a stale one is refused.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, hashOf } from "./canonical.js";
import { isDidPangea, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didpangea.js";
import { findKey } from "./identity.js";
import { credentialsHash, decodeLayerCredential, PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { verifyRegistryCard } from "./registry-card.js";
import type { AgentIdentity, C1CoreIdentity, KeyRecord, PassportEnvelope } from "./types.js";

export const REGISTRATION_POSSESSION_TYPE = "oap-registration-possession";

/** How stale a possession proof may be, in seconds. */
export const POSSESSION_WINDOW_SECONDS = 300;

/** How far ahead of its own clock a verifier will accept a possession proof. */
export const POSSESSION_CLOCK_SKEW_SECONDS = 60;

export interface PossessionStatement {
  typ: typeof REGISTRATION_POSSESSION_TYPE;
  did: string;
  passport_hash: string;
  credentials_hash: string;
  /**
   * The hash of the DID document being registered. Without it a captured proof could be replayed
   * with a document of the attacker's own, which is a DID takeover (SECURITY-REVIEW-2 2).
   */
  did_document_hash: string;
  /** What the record will say the DID is, and what it claims to be. Also covered, or a captured
   * proof turns an agent into an issuer with any role it likes. */
  kind: string;
  issuer_role: string | null;
  home_registry: string | null;
  iat: number;
}

export interface RegistrationPossessionOptions {
  passport: PassportEnvelope;
  identity: AgentIdentity;
  /** The DID document this registration will send. Its canonical hash is signed. */
  didDocument?: unknown;
  kind?: "agent" | "issuer";
  issuerRole?: string | null;
  /** The home registry the passport names, or null for a single-registry passport. */
  homeRegistry?: string | null;
  now?: Date;
}

/** The hash a possession proof signs for a DID document: canonical JSON, then SHA3-256. */
export function didDocumentHash(document: unknown): string {
  return hashOf(document);
}

/**
 * Sign the registration of this passport, with the DID's verification key.
 *
 * This is what `oap registry register` and `RegistryClient.register` send as `possession`.
 */
export async function registrationPossession(options: RegistrationPossessionOptions): Promise<string> {
  const now = options.now ?? new Date();
  const statement: PossessionStatement = {
    typ: REGISTRATION_POSSESSION_TYPE,
    did: options.identity.did,
    passport_hash: options.passport.passport_meta.passport_hash,
    credentials_hash: credentialsHash(options.passport),
    did_document_hash: didDocumentHash(options.didDocument ?? null),
    kind: options.kind ?? "agent",
    issuer_role: options.issuerRole ?? null,
    home_registry: options.homeRegistry ?? null,
    iat: Math.floor(now.getTime() / 1000),
  };
  const key = await signingKey(options.identity.keys.verification);
  return await new CompactSign(new TextEncoder().encode(canonicalize(statement)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.identity.did, options.identity.keys.verification.keyId),
    })
    .sign(key);
}

export interface PossessionVerdict {
  valid: boolean;
  did: string | null;
  keyId: string | null;
  errors: string[];
}

export interface VerifyPossessionOptions {
  possession: string;
  did: string;
  passport: PassportEnvelope;
  /**
   * The card that has to have signed it: the card of the record being replaced, or the C1 the
   * registration presents when there is no record yet.
   */
  authorizingCard: string;
  /**
   * The C1 this registration presents, when it presents one.
   *
   * It is what makes a rotation reportable: the proof cannot be signed by the key in the record
   * being replaced, because the point of a rotation is that the old key is gone. With this, a
   * proof signed by a key that provably succeeds the record's key is accepted
   * (SECURITY-REVIEW-CRYPTO-STATE 2).
   */
  presentedCard?: string | null;
  /** What this request actually registers. The statement has to name the same document and role. */
  didDocument?: unknown;
  kind?: "agent" | "issuer";
  issuerRole?: string | null;
  now?: Date;
  windowSeconds?: number;
}

/**
 * Check a proof of possession against the card that is allowed to authorise this registration.
 *
 * Every failure names what was wrong, because the caller is usually the DID's own operator
 * working out why a rotation was refused.
 */
export async function verifyRegistrationPossession(
  options: VerifyPossessionOptions,
): Promise<PossessionVerdict> {
  const errors: string[] = [];
  const verdict: PossessionVerdict = { valid: false, did: null, keyId: null, errors };

  let statement: PossessionStatement;
  let kid: string;
  try {
    const { payload, protectedHeader } = await decodePossession(options.possession);
    statement = payload;
    if (typeof protectedHeader.kid !== "string") {
      errors.push("the proof of possession has no kid");
      return verdict;
    }
    kid = protectedHeader.kid;
    if (protectedHeader.alg !== "EdDSA") {
      errors.push(`the proof of possession uses ${JSON.stringify(protectedHeader.alg)}, not EdDSA`);
    }
  } catch (error) {
    errors.push(`the proof of possession is unreadable: ${error instanceof Error ? error.message : "?"}`);
    return verdict;
  }

  if (statement.typ !== REGISTRATION_POSSESSION_TYPE) {
    errors.push(`the proof of possession is a ${JSON.stringify(statement.typ)}, not a registration statement`);
  }
  verdict.did = typeof statement.did === "string" ? statement.did : null;
  if (statement.did !== options.did) {
    errors.push(`the proof of possession is for ${String(statement.did)}, not ${options.did}`);
  }
  if (statement.passport_hash !== options.passport.passport_meta.passport_hash) {
    errors.push("the proof of possession authorises a different passport");
  }
  const expectedHash = credentialsHash(options.passport);
  if (statement.credentials_hash !== expectedHash) {
    errors.push("the proof of possession authorises different credentials");
  }
  if (options.didDocument !== undefined && statement.did_document_hash !== didDocumentHash(options.didDocument)) {
    errors.push("the proof of possession authorises a different DID document");
  }
  const kind = options.kind ?? "agent";
  if (statement.kind !== kind) {
    errors.push(`the proof of possession authorises a ${String(statement.kind)} registration, not a ${kind} one`);
  }
  const role = options.issuerRole ?? null;
  if ((statement.issuer_role ?? null) !== role) {
    errors.push(
      `the proof of possession authorises the issuer role ${JSON.stringify(statement.issuer_role ?? null)}, not ${JSON.stringify(role)}`,
    );
  }

  const now = options.now ?? new Date();
  const window = options.windowSeconds ?? POSSESSION_WINDOW_SECONDS;
  if (typeof statement.iat !== "number" || !Number.isFinite(statement.iat)) {
    errors.push("the proof of possession has no iat");
  } else {
    // One direction only: a proof from the future is not a proof, and an old one is expired. The
    // absolute value let a future-dated statement through (SECURITY-REVIEW-2 2).
    const age = now.getTime() / 1000 - statement.iat;
    if (age < -POSSESSION_CLOCK_SKEW_SECONDS) {
      errors.push(
        `the proof of possession is dated ${Math.round(-age)}s in the future: a statement about a time that has not happened authorises nothing`,
      );
    } else if (age > window) {
      errors.push(
        `the proof of possession is ${Math.round(age)}s old: sign a fresh one, the window is ${window}s`,
      );
    }
  }

  let did: string;
  let fragment: string;
  try {
    ({ did, fragment } = parseKeyId(kid));
  } catch (error) {
    errors.push(`the proof of possession's kid is malformed: ${error instanceof Error ? error.message : "?"}`);
    return verdict;
  }
  if (!isDidPangea(did)) {
    errors.push(`the proof of possession names ${did}, which is not a did:pangea identifier`);
  }
  if (did !== options.did) {
    errors.push(`the proof of possession is signed by a key of ${did}, not ${options.did}`);
  }
  verdict.keyId = keyIdFor(did, fragment);

  const card = await verifyRegistryCard(options.authorizingCard, options.did);
  if (!card.valid || card.card === null) {
    errors.push(
      `the card that has to authorise this registration does not verify: ${card.errors.join("; ")}`,
    );
    return verdict;
  }
  const current = card.card.payload;
  const record = findKey(current, fragment, { at: options.now ?? new Date() });
  if (record) {
    try {
      await compactVerify(options.possession, publicJwkFromMultibase(record.public_key_multibase));
    } catch {
      errors.push("the proof of possession does not verify against the key it names");
      return verdict;
    }
  } else {
    // Not a key of the record being replaced. Before refusing, ask whether it is that record's
    // successor: a rotation is reported by the key that replaced the old one, and refusing every
    // key that is not in the old card made a rotation impossible to report at all.
    const successor = await successorKey(options.presentedCard ?? null, current, fragment, errors);
    if (successor === null) return verdict;
    try {
      await compactVerify(options.possession, publicJwkFromMultibase(successor.public_key_multibase));
    } catch {
      errors.push("the proof of possession does not verify against the key it names");
      return verdict;
    }
  }

  verdict.valid = errors.length === 0;
  return verdict;
}

/**
 * Is `fragment` the successor of a key in `current`'s archive?
 *
 * The proof has to be checkable without trusting the presenter's word, so the claim is proved
 * from the presented card itself: it must be the same DID's C1, it must carry the record's key for
 * the same role with an `active_until`, and the key doing the signing must be the current key of
 * that role at a higher generation. A card that simply lists a different key proves nothing.
 */
async function successorKey(
  presentedCard: string | null,
  current: C1CoreIdentity,
  fragment: string,
  errors: string[],
): Promise<KeyRecord | null> {
  if (presentedCard === null) {
    errors.push(
      `key ${fragment} is not in the archive of the card this DID is registered under, so it cannot authorise a change to that record`,
    );
    return null;
  }
  const presented = await verifyRegistryCard(presentedCard, current.did);
  if (!presented.valid || presented.card === null) {
    errors.push(`the C1 presented with this registration does not verify: ${presented.errors.join("; ")}`);
    return null;
  }
  const next = presented.card.payload;
  if (next.did !== current.did) {
    errors.push(`the presented C1 is for ${next.did}, not ${current.did}`);
    return null;
  }
  const candidate = findKey(next, fragment, { at: new Date() });
  if (candidate === null || candidate.active_until !== null) {
    errors.push(
      `key ${fragment} is not a current key of this DID: it is neither in the record's card nor a current key of the card presented with this registration`,
    );
    return null;
  }
  const retired = next.key_archive.find(
    (entry) => entry.role === candidate.role && entry.active_until !== null && entry.key_id === retiredOf(current, candidate.role),
  );
  if (!retired) {
    errors.push(
      `key ${fragment} does not succeed a key of the record being replaced: the presented card does not retire this DID's ${candidate.role} key from that record`,
    );
    return null;
  }
  const generation = (keyId: string): number => Number(keyId.split("-")[1] ?? 0);
  if (generation(candidate.key_id) <= generation(retired.key_id)) {
    errors.push(
      `key ${fragment} is not newer than the ${retired.key_id} it would replace: a successor has a higher generation`,
    );
    return null;
  }
  return candidate;
}

/** The key id the record's card holds for a role, which is the one the successor has to retire. */
function retiredOf(current: C1CoreIdentity, role: KeyRecord["role"]): string | null {
  const entry = current.key_archive.find((candidate) => candidate.role === role);
  return entry ? entry.key_id : null;
}

async function decodePossession(
  possession: string,
): Promise<{ payload: PossessionStatement; protectedHeader: Record<string, unknown> }> {
  const parts = possession.split(".");
  if (parts.length !== 3) throw new PassportError("a proof of possession is a compact JWS");
  const header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
  const payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as PossessionStatement;
  if (payload === null || typeof payload !== "object") throw new PassportError("its payload is not an object");
  return { payload, protectedHeader: header };
}

/**
 * The C1 a passport presents, decoded, for a caller that needs the card without a passport.
 */
export function c1Of(passport: PassportEnvelope): string | null {
  const c1 = passport.credentials.C1_core_identity;
  if (typeof c1 !== "string") return null;
  try {
    decodeLayerCredential(c1);
    return c1;
  } catch {
    return null;
  }
}
