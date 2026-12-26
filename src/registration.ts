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
 *     `did:seshat` identifier can prove about itself — it commits to entropy, not to a key — so
 *     this proves possession of the key the record will name, and nothing more.
 *   - a **re-registration** must be signed by a key in the card the *existing* record holds. The
 *     holder can therefore replace its own registration (a key rotation is the normal case), and
 *     nobody else can, because nobody else has that key.
 *
 * The statement names the passport it authorises, by hash, so a signature cannot be lifted onto
 * a different passport, and it carries `iat` so a stale one is refused.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, duplicateMemberName, hashOf } from "./canonical.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { credentialsHash, decodeLayerCredential, PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { isDateSeconds } from "./time.js";
import { verifyRegistryCard } from "./registry-card.js";
import type { AgentIdentity, C1CoreIdentity, KeyRecord, PassportEnvelope } from "./types.js";

export const REGISTRATION_POSSESSION_TYPE = "seshat-registration-possession";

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
 * This is what `seshat registry register` and `RegistryClient.register` send as `possession`.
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
  /**
   * The home the statement names, or null when it names none.
   *
   * The registry reads it to refuse a proof signed for somewhere else: a statement naming another
   * registry is a claim about a home this registry is not, and storing it would put a record in the
   * log that the DID never authorised here (eleventh pass).
   */
  homeRegistry: string | null;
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
  const verdict: PossessionVerdict = { valid: false, did: null, keyId: null, homeRegistry: null, errors };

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
  verdict.homeRegistry = typeof statement.home_registry === "string" ? statement.home_registry : null;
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
  if (!isDidSeshat(did)) {
    errors.push(`the proof of possession names ${did}, which is not a did:seshat identifier`);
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
      await compactVerify(options.possession, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
    } catch {
      errors.push("the proof of possession does not verify against the key it names");
      return verdict;
    }
  } else {
    // Not a key of the record being replaced. There is no way to authenticate that from the card
    // presented with the request: a C1 for the same DID string can be minted by anyone, and the
    // succession rule that read the presented card accepted exactly that, so a stranger replaced a
    // registered record by retiring its key in a card of their own (ninth pass). A rotation is
    // reported by the key being replaced - it signs a statement that commits to the new card by
    // hash - and a key that is not in the record cannot authorise anything.
    errors.push(
      `key ${fragment} is not in the card this DID is registered under, so it cannot authorise a change to that record: a rotation is reported by the key being replaced, which signs the registration, and the card presented with it carries the successor`,
    );
    return verdict;
  }

  // The record is being replaced by a card. That card has to be a **strict extension** of the one
  // the record holds: every key the record has, unchanged, and still marked retired or revoked if
  // the record marked it so. A possession signed by the record's current key used to be enough with
  // any card at all, so a replay with a card from before a rotation moved the record's card
  // backwards and made the retired key current again - the anti-rollback check only fired when a
  // card retired the record's key with different material, and a card that forgets the key entirely
  // was never examined (tenth pass, finding 3).
  if (options.presentedCard !== null && options.presentedCard !== undefined) {
    const presented = await verifyRegistryCard(options.presentedCard, current.did);
    if (!presented.valid || presented.card === null) {
      errors.push(`the C1 presented with this registration does not verify: ${presented.errors.join("; ")}`);
      return verdict;
    }
    const rewritten = archiveNotAnExtension(current, presented.card.payload);
    if (rewritten !== null) {
      errors.push(rewritten);
      return verdict;
    }
  }

  verdict.valid = errors.length === 0;
  return verdict;
}

/**
 * Why the presented archive is not an extension of the record's, or null when it is.
 *
 * An extension keeps every key the record holds, with the same role and the same material, and keeps
 * a retirement or a revocation the record already recorded. It may add keys: that is what a rotation
 * is. Anything else rewrites the record's history, and a card that forgets a retirement is how a
 * retired key became current again (tenth pass, finding 3).
 */
function archiveNotAnExtension(record: C1CoreIdentity, presented: C1CoreIdentity): string | null {
  const now = presented.key_archive;
  for (const held of record.key_archive) {
    const next = now.find((entry) => entry.key_id === held.key_id);
    if (next === undefined) {
      return `the card presented with this registration drops ${held.key_id}, which the record holds: a card extends the record's archive, it does not rewrite it`;
    }
    if (next.role !== held.role || next.public_key_multibase !== held.public_key_multibase) {
      return `the card presented with this registration rewrites ${held.key_id} with different material than the record holds: a key id names one key, and this one is the record's`;
    }
    if (held.active_until !== null && held.active_until !== undefined && (next.active_until === null || next.active_until === undefined)) {
      return `the card presented with this registration un-retires ${held.key_id}, which the record holds as retired since ${held.active_until}: a retired key does not become current again`;
    }
    if (held.revoked_at !== null && held.revoked_at !== undefined && (next.revoked_at === null || next.revoked_at === undefined)) {
      return `the card presented with this registration un-revokes ${held.key_id}, which the record holds as revoked since ${held.revoked_at}: a revoked key does not come back`;
    }
    // And it cannot move the date later either. Un-retiring the key was refused; moving the instant
    // is the same move with the field still filled in, and it reopens the window the record closed:
    // a key the record retired at 11:00, presented as retired at 13:00, signs for 12:00 again
    // (eleventh pass, finding 3).
    const heldUntil = instantOrNull(held.active_until);
    const nextUntil = instantOrNull(next.active_until);
    if (heldUntil !== null && nextUntil !== null && nextUntil > heldUntil) {
      return `the card presented with this registration moves ${held.key_id}'s retirement from ${held.active_until} to ${next.active_until}: a card cannot reopen a window the record has closed`;
    }
    const heldRevoked = instantOrNull(held.revoked_at);
    const nextRevoked = instantOrNull(next.revoked_at);
    if (heldRevoked !== null && nextRevoked !== null && nextRevoked > heldRevoked) {
      return `the card presented with this registration moves ${held.key_id}'s revocation from ${held.revoked_at} to ${next.revoked_at}: a card cannot reopen a window the record has closed`;
    }
  }
  return null;
}

/** A date field as milliseconds, or null when it is absent or unreadable. */
function instantOrNull(value: string | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  const at = Date.parse(value);
  return Number.isNaN(at) ? null : at;
}

/**
 * Check a published statement against the saved registration fields and the registry's copy of
 * the card. Admission recency applies at the recorded registration time, not at lookup time.
 * Without the former card, this can confirm only keys permitted by the archive it has now.
 */
export async function checkPublishedRegistrationPossession(options: {
  possession: string;
  expected: Omit<PossessionStatement, "typ" | "iat">;
  card: C1CoreIdentity;
  registeredAt: Date;
}): Promise<string | null> {
  const { expected } = options;
  try {
    const { payload, protectedHeader } = await decodePossession(options.possession);
    const parts = options.possession.split(".");
    if (parts.slice(0, 2).some((part) => duplicateMemberName(Buffer.from(part, "base64url").toString("utf8")) !== null)) {
      return "registration possession is not an unambiguous compact JWS";
    }
    if (protectedHeader.alg !== "EdDSA" || typeof protectedHeader.kid !== "string" || payload.typ !== REGISTRATION_POSSESSION_TYPE) {
      return "registration possession does not name the expected signature and statement type";
    }
    if (payload.home_registry !== expected.home_registry) return "registration possession was signed for a different or missing home";
    for (const field of ["did", "passport_hash", "credentials_hash", "did_document_hash", "kind", "issuer_role"] as const) {
      if (payload[field] !== expected[field]) return `registration possession does not cover the record's ${field}`;
    }
    const { did, fragment } = parseKeyId(protectedHeader.kid);
    if (did !== expected.did || options.card.did !== did) return "registration possession does not name the subject's key";
    const registered = options.registeredAt.getTime() / 1000;
    if (!isDateSeconds(payload.iat) || !Number.isFinite(registered) ||
      registered - payload.iat < -POSSESSION_CLOCK_SKEW_SECONDS || registered - payload.iat > POSSESSION_WINDOW_SECONDS) {
      return "registration possession has no valid signing time near the recorded registration";
    }
    const at = new Date(payload.iat * 1000);
    const key = findKey(options.card, fragment, { at });
    if (key?.role !== "verification" || Math.floor(Date.parse(key.active_from) / 1000) > payload.iat) {
      return "registration possession is not signed by a verification key permitted by the published archive at signing";
    }
    await compactVerify(options.possession, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    return null;
  } catch {
    return "registration possession could not be read or its signature did not verify";
  }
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
