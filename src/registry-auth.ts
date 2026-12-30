// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Registry client authentication: who is calling, as a fact rather than an assumption.
 *
 * Today the registry has one shared bearer token, which says someone holds a string. It cannot say
 * which DID acted, so it cannot answer "may this party revoke this DID" - only "does this party know
 * the operator's password" - and every authority presents the same credential.
 *
 * This makes the caller a DID, proved by a signature over the request itself. That is the same move
 * the rest of the codebase makes: a credential is worth what the key that signed it is worth, and the
 * registry should not be the one place where a shared string stands in for a key.
 *
 * The signed description covers the method, the path, the query, the body's canonical hash, the
 * registry's own DID, the time and a nonce. The body is hashed in its RFC 8785 canonical form rather
 * than its raw bytes, so whitespace and key order do not matter and a re-serialised body cannot be
 * smuggled past the signature.
 */

import { randomUUID } from "node:crypto";
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CompactSign, compactVerify, importJWK } from "jose";
import { canonicalize, hashOf } from "./canonical.js";
import { parseKeyId, publicJwkFromMultibase, roleOfFragment } from "./didseshat.js";
import { signHttpRequest } from "./http-signature.js";
import { isDateSeconds } from "./time.js";
import type { AgentKeyPair } from "./types.js";

/** The scheme name in the Authorization header. */
export const REQUEST_SIGNATURE_SCHEME = "Seshat-Sig";

/** How far from the registry's clock a signed request may be. */
export const REQUEST_MAX_AGE_SECONDS = 120;

export interface SignedRequestFields {
  method: string;
  path: string;
  /** The query string as sent, without the leading `?`. Empty when there is none. */
  query: string;
  /** The parsed body, or null when there is none. Canonicalised before hashing. */
  body: unknown;
  /** The registry's own DID: a signature for one registry does not authorise another. */
  registry: string;
  /** Seconds since the epoch. */
  iat: number;
  nonce: string;
}

/** What a signature covers: the request, and which registry it is for. */
export function canonicalRequest(fields: SignedRequestFields): string {
  return canonicalize({
    method: fields.method.toUpperCase(),
    path: fields.path,
    query: fields.query,
    body: fields.body === null || fields.body === undefined ? null : hashOf(fields.body),
    registry: fields.registry,
    iat: fields.iat,
    nonce: fields.nonce,
  });
}

/** Sign a request with the caller's verification key, returning the Authorization header value. */
export async function signRequest(options: SignedRequestFields & { key: AgentKeyPair; signerDid: string }): Promise<string> {
  if (options.key.role !== "verification") {
    throw new Error(`a request is signed with a verification key, got a ${options.key.role} key`);
  }
  const jws = await new CompactSign(new TextEncoder().encode(canonicalRequest(options)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "seshat-request+jws",
      kid: `${options.signerDid}#${options.key.keyId}`,
    })
    .sign(await importJWK(options.key.privateKeyJwk, "EdDSA"));
  return `${REQUEST_SIGNATURE_SCHEME} ${jws}`;
}

export interface Rfc9421RequestFields {
  method: string;
  /** The absolute URL the request targets, as the sender requests it. */
  url: string;
  /** The body as sent, or null. A body is covered by its digest. */
  body?: Uint8Array | null;
  signerDid: string;
  /** The verification key fragment, without the DID. */
  fragment: string;
  /** A value unique to this request. Generated when absent; required of a state-changing request. */
  nonce?: string;
  now?: Date;
}

/**
 * Sign a request with HTTP message signatures, RFC 9421, returning the headers to send with it.
 *
 * This is the same signature the registry already asks for, expressed in a header set a peer that
 * has never read this protocol's code can check: `Signature-Input`, `Signature`, and a
 * `Content-Digest` when there is a body. The `keyid` is the same `did#fragment` the other scheme uses,
 * so a verifier resolves the key the same way either way.
 */
export async function signRfc9421Request(
  options: Rfc9421RequestFields & { key: AgentKeyPair },
): Promise<Record<string, string>> {
  if (options.key.role !== "verification") {
    throw new Error(`a request is signed with a verification key, got a ${options.key.role} key`);
  }
  return await signHttpRequest(
    { method: options.method, url: options.url, headers: {}, body: options.body ?? null },
    { keyid: `${options.signerDid}#${options.fragment}`, privateKeyJwk: options.key.privateKeyJwk as unknown as Record<string, unknown> },
    { created: Math.floor((options.now ?? new Date()).getTime() / 1000), nonce: options.nonce ?? randomUUID() },
  );
}

/** The JWS out of an Authorization header, or null when the header is not a signed request. */
export function signedRequestFrom(header: string | undefined): string | null {
  if (typeof header !== "string") return null;
  const match = /^Seshat-Sig\s+(.+)$/i.exec(header.trim());
  return match ? (match[1] as string).trim() : null;
}

export interface RequestSignatureVerdict {
  ok: boolean;
  /** The DID that signed, when the signature verified. */
  did: string | null;
  problems: string[];
}

export interface VerifyRequestOptions {
  authorization: string | undefined;
  method: string;
  path: string;
  query: string;
  body: unknown;
  /** The registry's own DID, which the signature must name. */
  registry: string;
  /** Resolve the exact verification key named by the fragment at the signed instant. */
  resolveKey: (did: string, at: Date, fragment: string) => string | null;
  /** Optional in-memory replay cache for standalone callers, with inclusive acceptance deadlines. */
  seenNonces?: Map<string, number>;
  /** Atomic nonce claim when the caller owns persistent replay protection. Takes priority over seenNonces. */
  consumeNonce?: (key: string, deadline: number, now: number, did?: string) => boolean;
  now?: Date;
  maxAgeSeconds?: number;
}

/** Called inside the registry's directory lock. A successful claim is durable before routing a write. */
/**
 * How many unexpired nonces one identifier may hold, and how many the file holds in total.
 *
 * The store exists so a nonce cannot be spent twice, which means it has to be bounded or it is a way to fill a disk.
 * Bounded wrongly, it is worse than that: a cap that refuses the whole store when it is reached lets anyone who can
 * sign one request deny every other signed request on the registry. The cap is therefore per identifier, and the
 * identifier that reaches it is the only one refused. (SECURITY: F7)
 */
const NONCE_CAP_PER_DID = 512;
const NONCE_CAP_TOTAL = 65_536;

export function consumePersistedNonce(dir: string, key: string, deadline: number, now: number, did = ""): boolean {
  const file = join(dir, "signed-request-nonces.json");
  let entries: [string, number, string][] = [];
  let latest = now;
  try {
    const saved = JSON.parse(readFileSync(file, "utf8")) as { entries?: unknown; latest?: unknown };
    if (!Number.isSafeInteger(saved.latest) || !Array.isArray(saved.entries) ||
        saved.entries.some((entry) => !Array.isArray(entry) || (entry.length !== 2 && entry.length !== 3) ||
          typeof entry[0] !== "string" || !Number.isSafeInteger(entry[1]) ||
          (entry.length === 3 && typeof entry[2] !== "string"))) {
      throw new Error("the signed-request nonce store is unreadable");
    }
    latest = saved.latest as number;
    // Entries written before the store knew whose nonce it was keep an empty owner: they still expire.
    entries = (saved.entries as [string, number, string?][]).map(([k, expires, owner]) => [k, expires, owner ?? ""]);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (now < latest) throw new Error("the registry clock moved backwards; signed requests cannot be accepted yet");
  const spent = new Map(entries.filter(([, expires]) => expires >= now).map(([k, expires, owner]) => [k, { expires, owner }] as const));
  if (spent.has(key)) return false;
  const mine = [...spent.values()].filter((entry) => entry.owner === did).length;
  if (mine >= NONCE_CAP_PER_DID) {
    throw new Error(
      `${did === "" ? "this caller" : did} has ${mine} unexpired signed requests outstanding, the most one identifier may hold; the request is refused until they expire`,
    );
  }
  if (spent.size >= NONCE_CAP_TOTAL) {
    throw new Error("the registry holds as many unexpired signed requests as it will keep; the request is refused until some expire");
  }
  spent.set(key, { expires: deadline, owner: did });
  const tmp = `${file}.${randomUUID()}.tmp`;
  try {
    const fd = openSync(tmp, "wx", 0o600);
    try {
      writeFileSync(fd, JSON.stringify({ latest: now, entries: [...spent].map(([k, entry]) => [k, entry.expires, entry.owner]) }));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, file);
    const parent = openSync(dir, "r");
    try { fsyncSync(parent); } finally { closeSync(parent); }
  } finally {
    rmSync(tmp, { force: true });
  }
  return true;
}

/**
 * Check a signed request.
 *
 * The order matters: the signature is checked before anything it claims is believed, and the nonce is
 * only recorded once the signature holds, so an attacker cannot burn nonces it cannot sign for.
 */
export async function verifyRequestSignature(options: VerifyRequestOptions): Promise<RequestSignatureVerdict> {
  const problems: string[] = [];
  const now = options.now ?? new Date();
  const maxAge = options.maxAgeSeconds ?? REQUEST_MAX_AGE_SECONDS;
  const jws = signedRequestFrom(options.authorization);
  if (jws === null) return { ok: false, did: null, problems: ["no signed request: the Authorization header is not Seshat-Sig"] };

  let claims: SignedRequestFields;
  try {
    const protectedHeader = JSON.parse(Buffer.from(jws.split(".")[0] ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
    if (protectedHeader.typ !== "seshat-request+jws") {
      return { ok: false, did: null, problems: [`the request is typed ${JSON.stringify(protectedHeader.typ)} rather than "seshat-request+jws"`] };
    }
    const kid = protectedHeader.kid;
    if (typeof kid !== "string") return { ok: false, did: null, problems: ["the signed request carries no kid"] };
    const { did, fragment } = parseKeyId(kid);
    if (protectedHeader.alg !== "EdDSA" || roleOfFragment(fragment) !== "verification") {
      return { ok: false, did: null, problems: [`${kid} is not an EdDSA verification key for a signed request`] };
    }
    // The signed instant is inside the payload, and a key retired after that instant still signed the
    // request, so the key is resolved as of it rather than as of now.
    const unverified = JSON.parse(Buffer.from(jws.split(".")[1] ?? "", "base64url").toString("utf8")) as { iat?: unknown };
    if (!isDateSeconds(unverified.iat) || !Number.isSafeInteger(unverified.iat)) {
      return { ok: false, did: null, problems: ["the signed request carries no usable iat"] };
    }
    const signedAt = new Date(unverified.iat * 1000);
    const multibase = options.resolveKey(did, signedAt, fragment);
    if (multibase === null) {
      return { ok: false, did: null, problems: [`no verification key ${kid} at the signed instant`] };
    }
    const verified = await compactVerify(jws, publicJwkFromMultibase(multibase), { algorithms: ["EdDSA"] });
    const covered = new TextDecoder().decode(verified.payload);
    const claimed = JSON.parse(covered) as Partial<SignedRequestFields>;
    if (typeof claimed.iat !== "number" || !Number.isSafeInteger(claimed.iat) ||
        typeof claimed.nonce !== "string" || claimed.nonce.length === 0 || claimed.nonce.length > 256) {
      return { ok: false, did: null, problems: ["the signed request carries no usable iat or nonce"] };
    }
    const expected = canonicalRequest({
      method: options.method,
      path: options.path,
      query: options.query,
      body: options.body,
      registry: options.registry,
      iat: claimed.iat,
      nonce: claimed.nonce,
    });
    if (covered !== expected) {
      return {
        ok: false,
        did: null,
        problems: ["the signature does not cover this request: method, path, query, body, registry, iat or nonce differ from what was signed"],
      };
    }
    claims = JSON.parse(covered) as SignedRequestFields;
    if (claims.registry !== options.registry) {
      return { ok: false, did: null, problems: [`the request was signed for ${claims.registry}, not for this registry`] };
    }
    const age = Math.floor(now.getTime() / 1000) - claims.iat;
    if (!Number.isFinite(age)) return { ok: false, did: null, problems: ["the signed request carries no usable iat"] };
    if (age > maxAge) return { ok: false, did: null, problems: [`the signed request is ${age}s old, beyond the ${maxAge}s this registry accepts`] };
    if (age < -60) return { ok: false, did: null, problems: ["the signed request is dated in the future"] };
    const nowSeconds = Math.floor(now.getTime() / 1000);
    const deadline = claims.iat + maxAge;
    const nonceKey = hashOf({ did, nonce: claims.nonce });
    let accepted = true;
    if (options.consumeNonce !== undefined) {
      accepted = options.consumeNonce(nonceKey, deadline, nowSeconds, did);
    } else if (options.seenNonces !== undefined) {
      for (const [key, expires] of options.seenNonces) {
        if (expires < nowSeconds) options.seenNonces.delete(key);
      }
      accepted = !options.seenNonces.has(nonceKey);
      if (accepted) options.seenNonces.set(nonceKey, deadline);
    }
    if (!accepted) return { ok: false, did: null, problems: ["this nonce has already been used: a signed request is not replayable"] };
    return { ok: true, did, problems: [] };
  } catch (error) {
    return {
      ok: false,
      did: null,
      problems: [`the signed request does not verify: ${error instanceof Error ? error.message : "?"}`],
    };
  }
}

/** Who may call which state-changing route. */
export type RouteRule =
  /** The caller must be the DID the request is about. */
  | "subject"
  /** The caller must be an operator DID. */
  | "operator"
  /** The subject itself, or an operator, or a guard the operator names. */
  | "subject-or-authority"
  /** The caller must be the DID the request names as the voucher. */
  | "voucher"
  /** The generic authority check allows the request; the route can require its own proof. */
  | "anyone"
  /** An operator or a guard, and never the DID the request is about: a sanction is an authority's act. */
  | "authority";

export const AUTHORITY: Record<string, { rule: RouteRule; description: string }> = {
  "POST /register": { rule: "anyone", description: "the subject's possession proof is the authority; a signature, when present, must be the subject's" },
  "POST /status/reserve": {
    rule: "anyone",
    description:
      "signed by default: the reservation handler requires the request and its C1 to be signed by the same verification key. This proves key possession, not ownership of an unregistered DID. Unsigned reservations require an explicit operator opt-out",
  },
  "POST /status/release": { rule: "subject-or-authority", description: "the subject, or the operator" },
  "POST /revoke/self": { rule: "subject", description: "a signed request from the subject for its own DID" },
  "POST /revoke": { rule: "subject-or-authority", description: "the subject may always revoke itself; the operator and its guards may revoke anyone" },
  "POST /deactivate": { rule: "operator", description: "deactivation is final, so only the operator" },
  "POST /vouch": { rule: "voucher", description: "a vouch is the voucher's own statement" },
  "POST /vouch/anchor": { rule: "operator", description: "anchoring a vouch is the operator's act" },
  "POST /suspend": {
    rule: "authority",
    description: "a sanction is an authority's act - an operator or a guard - and never the DID it suspends",
  },
  "POST /suspend/lift": {
    rule: "authority",
    description: "lifting a sanction is an authority's act too: a subject cannot lift its own suspension",
  },
  "POST /mtp": {
    rule: "subject-or-authority",
    description: "the subject files its own quarterly report, or the operator files it on the agent's behalf",
  },
  "POST /mtp/sweep": { rule: "operator", description: "the sweep acts on every record at once, so it is the operator's alone" },
};

export interface AuthorizeOptions {
  route: string;
  callerDid: string | null;
  targetDid: string | null;
  operatorDids: readonly string[];
  guardDids?: readonly string[];
}

/**
 * Whether this caller may make this call.
 *
 * Two rules carry more weight than the table: a subject may always revoke itself and never anyone
 * else, and an operator's authority adds nothing to a registration, because a registration already
 * needs the subject's own possession proof.
 */
export function authorizeRequest(options: AuthorizeOptions): { ok: boolean; problems: string[] } {
  const entry = AUTHORITY[options.route];
  if (entry === undefined) return { ok: false, problems: [`${options.route} has no authority rule, so nobody may call it`] };
  const caller = options.callerDid;
  const target = options.targetDid;
  const isOperator = caller !== null && options.operatorDids.includes(caller);
  const isGuard = caller !== null && (options.guardDids ?? []).includes(caller);

  switch (entry.rule) {
    case "anyone":
      if (caller !== null && target !== null && caller !== target) {
        return { ok: false, problems: [`${caller} signed a request about ${target}, and this route is the subject's own`] };
      }
      return { ok: true, problems: [] };
    case "subject":
      if (caller === null) return { ok: false, problems: [`${options.route} needs a signed request from the subject`] };
      if (target !== null && caller !== target) {
        return { ok: false, problems: [`${caller} may not act for ${target}: a subject acts for itself`] };
      }
      return { ok: true, problems: [] };
    case "operator":
      if (isOperator) return { ok: true, problems: [] };
      return { ok: false, problems: [`${options.route} is the operator's, and ${caller ?? "an unsigned caller"} is not one`] };
    case "subject-or-authority":
      if (caller !== null && target !== null && caller === target) return { ok: true, problems: [] };
      if (isOperator || isGuard) return { ok: true, problems: [] };
      return {
        ok: false,
        problems: [`${caller ?? "an unsigned caller"} may not act on ${target ?? "this DID"}: neither the subject, nor an operator, nor a guard`],
      };
    case "authority":
      if (caller !== null && target !== null && caller === target) {
        return { ok: false, problems: [`${caller} is the DID this request is about, and ${options.route} is an authority's act`] };
      }
      if (isOperator || isGuard) return { ok: true, problems: [] };
      return {
        ok: false,
        problems: [`${caller ?? "an unsigned caller"} may not call ${options.route} on ${target ?? "this DID"}: neither an operator nor a guard`],
      };
    case "voucher":
      if (caller !== null && target !== null && caller === target) return { ok: true, problems: [] };
      return { ok: false, problems: [`a vouch must be signed by the voucher itself, not by ${caller ?? "nobody"}`] };
    default:
      return { ok: false, problems: [`${options.route} has an unknown rule ${JSON.stringify(entry.rule)}`] };
  }
}

/** The reservation labels must match the verified protected key, not establish DID ownership. */
export function reservationCardLabelProblem(layer: unknown, did: string, fragment: string): string | null {
  const identity = layer as {
    did?: unknown;
    cryptographic_keys?: { verification_key?: { key_id?: unknown } };
  } | null;
  if (identity?.did !== did) return "the signed C1 layer DID does not match the request DID";
  if (identity.cryptographic_keys?.verification_key?.key_id !== fragment) {
    return "the signed C1 verification key ID does not match the protected key fragment";
  }
  return null;
}

/**
 * The C1 a reservation carries, built from the subject's own keys.
 *
 * A reservation happens before a passport exists - the passport has to declare the status entry the
 * reservation hands out - so there is no issued C1 to send. This is the smallest credential that can
 * bind the reservation to a key: the subject's DID, its verification key, signed by that key. The
 * registry checks key possession and matching DID labels. It does not treat this as a passport
 * or proof of ownership of an unregistered DID.
 */
export async function reservationBindingC1(options: {
  identity: { did: string; keys: { verification: AgentKeyPair } };
  now?: Date;
}): Promise<string> {
  const now = options.now ?? new Date();
  const key = options.identity.keys.verification;
  const layer = {
    did: options.identity.did,
    did_document_url: null,
    agent_name: "reservation",
    agent_version: "0",
    created_at: now.toISOString(),
    creator_did: null,
    cryptographic_keys: {
      verification_key: {
        key_id: key.keyId,
        key_type: "Ed25519VerificationKey2020",
        public_key_multibase: key.publicKeyMultibase,
        active_from: now.toISOString(),
        active_until: null,
        revoked_at: null,
      },
      key_agreement_key: null,
      assertion_key: null,
    },
    key_archive: [],
    key_rotation_history: [],
    last_key_rotation: null,
  };
  const payload = {
    iss: options.identity.did,
    sub: options.identity.did,
    jti: `urn:uuid:reservation-${now.getTime()}`,
    nbf: Math.floor(now.getTime() / 1000),
    iat: Math.floor(now.getTime() / 1000),
    exp: Math.floor(now.getTime() / 1000) + 300,
    seshat: {
      layer: "C1_core_identity",
      issuer_role: "agent",
      layer_hash: hashOf(layer),
      type: ["VerifiableCredential"],
      context: [],
      derived_from: null,
    },
    layer,
  };
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${options.identity.did}#${key.keyId}` })
    .sign(await importJWK(key.privateKeyJwk, "EdDSA"));
}
