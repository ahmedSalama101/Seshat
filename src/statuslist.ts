// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Status lists (Seshat v0.4, Phase 2): revocation a verifier can actually check.
 *
 * v0.3 revocation was a local file: whoever happened to receive it knew, and everyone else
 * verified a revoked passport happily. This module replaces that with a credential a
 * verifier fetches at verification time:
 *
 *   - a status list credential is a VC signed by whoever maintains the list, whose subject
 *     is a compressed bitstring;
 *   - every revocable credential carries a `credentialStatus` entry naming the list and the
 *     index of its own bit;
 *   - the verifier fetches the list, verifies its signature, and reads the bit.
 *
 * The rule that matters: **fail closed**. If a credential declares a status entry and the
 * verifier cannot obtain and verify that list, the credential does not verify. An outage, a
 * 404 or a tampered list is never read as "not revoked".
 *
 * The bitstring format follows the W3C Bitstring Status List working draft: bit `i` lives in
 * byte `floor(i / 8)` at position `i % 8`, counted from the least significant bit, and the
 * whole bitstring is GZIP-compressed and base64url-encoded without padding.
 */

import { isDateSeconds, isoText } from "./time.js";
import { gzipSync, gunzipSync } from "node:zlib";
import { CompactSign } from "jose";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { signingKey } from "./keys.js";
import { decodeCredentialHeader, decodeLayerCredential, PassportError } from "./issue.js";
import { addressClassWords, allowLocalRegistries, classifyRegistryAddress, isLocalAddress } from "./registry-address.js";
import { findKey, instantOf } from "./identity.js";
import { hashOf } from "./canonical.js";
import { observationsForLegacySerials } from "./trust-list-memory.js";
import { VC_CONTEXT, type AgentKeyPair, type C1CoreIdentity, type CredentialStatus } from "./types.js";
import { compactVerify } from "jose";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { httpRequest } from "./http.js";

export const STATUS_LIST_TYPE = "BitstringStatusListCredential";
/** The `credentialSubject.type` of a status list, which the published schema pins. */
export const STATUS_LIST_SUBJECT_TYPE = "BitstringStatusList";
export const STATUS_ENTRY_TYPE = "BitstringStatusListEntry";
export const STATUS_PURPOSE = "revocation";

/** 131072 bits = 16 KiB uncompressed, the working draft's recommended minimum. */
export const DEFAULT_STATUS_LIST_SIZE = 131072;

/** How long a status list stays valid. Short: a stale list is a stale answer. */
export const DEFAULT_STATUS_LIST_VALIDITY_SECONDS = 24 * 60 * 60;

/** The status entry a credential carries. Defined in types.ts so the envelope can name it. */
export type StatusListEntry = CredentialStatus;

export interface BitstringStatusListCredentialPayload {
  iss: string;
  jti: string;
  nbf: number;
  iat: number;
  exp: number;
  seshat: {
    type: string[];
    context: string[];
    statusPurpose: typeof STATUS_PURPOSE;
  };
  credentialSubject: {
    id: string;
    type: "BitstringStatusList";
    statusPurpose: typeof STATUS_PURPOSE;
    /** base64url(GZIP(bitstring)) */
    encodedList: string;
    /**
     * Monotonic per issuer, like a trust list's. Without it a verifier cannot tell this list from
     * an older one it already saw, so an on-path attacker replays a list signed before a
     * revocation and the revoked credential reads as valid (SECURITY-REVIEW-CRYPTO-STATE 3).
     */
    serial?: number;
  };
}

/** A decoded list: its identifier, purpose and bits. */
export interface DecodedStatusList {
  id: string;
  issuer: string;
  purpose: string;
  /** The issuer's serial for this list, or null when it published none. */
  serial: number | null;
  size: number;
  bits: Uint8Array;
  issuedAt: string;
  expiresAt: string;
  /** Seconds between the list's own `iat` and the moment it was verified. */
  ageSeconds: number;
}

export function encodeBitstring(bits: Uint8Array): string {
  return gzipSync(Buffer.from(bits), { level: 9 }).toString("base64url");
}

/**
 * The most a status list may decode to: 1 MiB, which is 8,388,608 bits and sixty-four times the
 * capacity this implementation publishes. The ceiling exists because GZIP is a decompressor that
 * will happily produce a thousand times its input: a 348 KB encoded list measured 268 MB decoded,
 * before anything had checked that the list was even signed (SECURITY-REVIEW-FUZZ 4, PRIVACY-DOS 1).
 */
export const MAX_STATUS_LIST_BYTES = 1 << 20;

export function decodeBitstring(encoded: string, options: { maxBytes?: number } = {}): Uint8Array {
  if (typeof encoded !== "string" || encoded.length === 0) {
    throw new PassportError("encodedList must be a non-empty base64url string");
  }
  const maxBytes = options.maxBytes ?? MAX_STATUS_LIST_BYTES;
  let raw: Buffer;
  try {
    raw = gunzipSync(Buffer.from(encoded, "base64url"), { maxOutputLength: maxBytes });
  } catch (error) {
    // zlib stops at the ceiling rather than growing the process, and says which ceiling it hit.
    const code = (error as { code?: string }).code;
    if (code === "ERR_BUFFER_TOO_LARGE" || /maxOutputLength|buffer too large/i.test(String(error))) {
      throw new PassportError(
        `encodedList decodes to more than ${maxBytes} bytes, which this verifier refuses: a status list is bounded, so a list that exceeds the bound is not one`,
      );
    }
    throw new PassportError("encodedList is not valid GZIP");
  }
  return new Uint8Array(raw);
}

/**
 * The bit at `index`, counted from the left: bit `i` is the most significant bit of byte
 * `floor(i/8)`, `0x80 >> (i % 8)`. SPEC §9.1 and the encoding vector count this way; an earlier
 * build counted from the least significant bit and read revoked credentials as clear.
 */
export function bitAt(bits: Uint8Array, index: number): boolean {
  if (!Number.isInteger(index) || index < 0) throw new PassportError(`status list index must be a non-negative integer, got ${index}`);
  const byte = Math.floor(index / 8);
  if (byte >= bits.length) {
    throw new PassportError(`status list index ${index} is outside a list of ${bits.length * 8} bits`);
  }
  // Bit i is the most significant bit of byte floor(i/8): `0x80 >> (i % 8)`. SPEC §9.1 and
  // conformance/vectors/status-list-encoding.json both pin that order, and this used to count from
  // the least significant bit instead, which put a revoked credential's bit where a conforming
  // verifier never looks: index 17 landed on 22.
  return ((bits[byte] as number) & (0x80 >> (index % 8))) !== 0;
}

export function setBit(bits: Uint8Array, index: number, value: boolean): void {
  const byte = Math.floor(index / 8);
  if (byte >= bits.length) {
    throw new PassportError(`status list index ${index} is outside a list of ${bits.length * 8} bits`);
  }
  const mask = 0x80 >> (index % 8);
  bits[byte] = value ? (bits[byte] as number) | mask : (bits[byte] as number) & ~mask;
}

export interface IssueStatusListOptions {
  issuerDid: string;
  /** The list issuer's verification key: a list is a claim about others. */
  issuerKey: AgentKeyPair;
  /** Bits in the list. Default 131072. */
  size?: number;
  /** Indexes already revoked when the list is published. */
  revoked?: number[];
  /** Identifier of the list itself. Defaults to `<issuer>#statuslist`. */
  id?: string;
  now?: Date;
  validForSeconds?: number;
  /** Strictly greater than every serial this issuer published before, when it keeps one. */
  serial?: number;
}

/**
 * Issue a status list credential.
 *
 * The list is a credential like any other: signed by its issuer's verification key, expiring
 * quickly, and verified by the reader before a single bit is trusted.
 */
export async function issueStatusListCredential(
  options: IssueStatusListOptions,
): Promise<string> {
  if (options.issuerKey.role !== "verification") {
    throw new PassportError(
      `a status list must be signed with a verification key, got a ${options.issuerKey.role} key`,
    );
  }
  if (!isDidSeshat(options.issuerDid)) {
    throw new PassportError("a status list issuer must be a did:seshat identifier");
  }
  const size = options.size ?? DEFAULT_STATUS_LIST_SIZE;
  if (!Number.isInteger(size) || size <= 0 || size % 8 !== 0) {
    throw new PassportError("status list size must be a positive multiple of 8");
  }
  const bits = new Uint8Array(size / 8);
  for (const index of options.revoked ?? []) setBit(bits, index, true);

  const now = options.now ?? new Date();
  const iat = Math.floor(now.getTime() / 1000);
  const id = options.id ?? `${options.issuerDid}#statuslist`;
  const payload: BitstringStatusListCredentialPayload = {
    iss: options.issuerDid,
    jti: id,
    nbf: iat,
    iat,
    exp: iat + (options.validForSeconds ?? DEFAULT_STATUS_LIST_VALIDITY_SECONDS),
    seshat: {
      type: ["VerifiableCredential", STATUS_LIST_TYPE],
      context: [VC_CONTEXT],
      statusPurpose: STATUS_PURPOSE,
    },
    credentialSubject: {
      id: `${id}#list`,
      type: "BitstringStatusList",
      statusPurpose: STATUS_PURPOSE,
      encodedList: encodeBitstring(bits),
      // Always present: a list with no serial is one a verifier must refuse, so omitting it here
      // produced a first list its own reader would not read.
      serial: options.serial ?? 1,
    },
  };
  const key = await signingKey(options.issuerKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.issuerDid, options.issuerKey.keyId),
    })
    .sign(key);
}

/** Read a status list without verifying it. Nothing here is trustworthy until verified. */
export function decodeStatusListCredential(credential: string): BitstringStatusListCredentialPayload {
  const parts = credential.split(".");
  if (parts.length !== 3) throw new PassportError("status list is not a compact JWS");
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("status list payload is not valid base64url JSON");
  }
  if (payload === null || typeof payload !== "object") {
    throw new PassportError("status list payload is not an object");
  }
  return payload as BitstringStatusListCredentialPayload;
}

export interface StatusListKeyContext {
  /** DID -> that issuer's own C1 credential, so its key resolves offline. */
  cards: Record<string, string>;
  /**
   * DIDs whose card came with the passport being checked. `did:seshat` commits to entropy, not to
   * a key, so a card that verifies proves a signature and not who made it. When the list's
   * publisher is a party other than the credential's issuer, a card from this set cannot decide
   * revocation: that would let the presenter choose the key that answers a question about itself.
   */
  presenterCards?: Set<string>;
}

export interface StatusListVerdict {
  valid: boolean;
  errors: string[];
  list: DecodedStatusList | null;
  /**
   * SHA3-256 over the canonical signed payload, present only for a verified list. A serial alone
   * cannot tell a republication from a rollback at the same serial; the digest is what can.
   */
  digest?: string;
}

/**
 * Verify a status list credential: structure, issuer key, signature, purpose, expiry, and
 * that the bitstring decodes. A list that fails any of these is not used at all.
 */
export async function verifyStatusListCredential(options: {
  credential: string;
  ctx: StatusListKeyContext;
  now?: Date;
  clockSkewSeconds?: number;
  maxAgeSeconds?: number;
  lastSeenSerial?: number;
  /** The digest this verifier holds for `lastSeenSerial`, so an equal serial with other content is refused. */
  lastSeenDigest?: string;
}): Promise<StatusListVerdict> {
  try {
    return await verifyStatusListCredentialUnguarded(options);
  } catch (error) {
    // Total by contract: a list shaped in a way no check expected is a refusal that names the
    // class of error, not a throw into the caller's request handler (SECURITY-REVIEW-FUZZ 7).
    return {
      valid: false,
      list: null,
      errors: [`the verifier could not read this status list (${error instanceof Error ? error.name : "error"})`],
    };
  }
}

async function verifyStatusListCredentialUnguarded(options: {
  credential: string;
  ctx: StatusListKeyContext;
  now?: Date;
  clockSkewSeconds?: number;
  /**
   * The verifier's own freshness policy: refuse a list issued more than this many seconds
   * before now, however long the list itself claims to be valid. Unset means the list's own
   * `exp` is the only limit, which is the default because a policy belongs to the relying
   * party and not to the list's issuer.
   */
  maxAgeSeconds?: number;
  /**
   * The highest serial this verifier has already seen from this issuer. A list at or below it is
   * refused: the same serial is the same list read twice, a lower one is an older state being
   * replayed over a newer one.
   */
  lastSeenSerial?: number;
  /** The digest this verifier holds for `lastSeenSerial`, so an equal serial with other content is refused. */
  lastSeenDigest?: string;
}): Promise<StatusListVerdict> {
  const errors: string[] = [];
  const now = options.now ?? new Date();
  const skew = options.clockSkewSeconds ?? 60;

  let payload: BitstringStatusListCredentialPayload;
  let header: Record<string, unknown>;
  try {
    payload = decodeStatusListCredential(options.credential);
    header = decodeCredentialHeader(options.credential);
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : "unreadable status list"], list: null };
  }

  if (header.alg !== "EdDSA" || typeof header.kid !== "string") {
    errors.push("status list must be a compact JWS with alg=EdDSA and a kid");
  }
  const types = Array.isArray(payload.seshat?.type) ? payload.seshat.type : [];
  if (!types.includes(STATUS_LIST_TYPE)) errors.push(`seshat.type must include ${STATUS_LIST_TYPE}`);
  if (payload.seshat?.statusPurpose !== STATUS_PURPOSE) {
    errors.push(`statusPurpose must be ${STATUS_PURPOSE}, got ${JSON.stringify(payload.seshat?.statusPurpose)}`);
  }
  if (payload.credentialSubject?.statusPurpose !== STATUS_PURPOSE) {
    errors.push("credentialSubject.statusPurpose does not match the credential");
  }
  if (!isDidSeshat(payload.iss)) errors.push("status list issuer must be a did:seshat identifier");
  // The schema is the contract: a list that does not meet it is not a list this protocol defines,
  // and reading a bit out of one is reading a bit out of something nobody specified.
  if (typeof payload.jti !== "string" || payload.jti.length === 0) {
    errors.push("status list has no jti, so it does not name itself and cannot be matched to the identifier it was fetched under");
  }
  // A NumericDate is an integer number of seconds. `isDateSeconds` bounds the value; it does not
  // insist on a whole second, and the schema does.
  if (!isDateSeconds(payload.iat) || !Number.isInteger(payload.iat)) {
    errors.push("status list has no iat, or an iat that is not whole seconds");
  }
  if (!isDateSeconds(payload.nbf) || !Number.isInteger(payload.nbf)) {
    errors.push("status list has no nbf, or an nbf that is not whole seconds");
  }
  if (payload.exp !== undefined && !Number.isInteger(payload.exp)) {
    errors.push("status list exp is not whole seconds");
  }
  if (payload.credentialSubject?.type !== STATUS_LIST_SUBJECT_TYPE) {
    errors.push(`credentialSubject.type must be ${STATUS_LIST_SUBJECT_TYPE}, got ${JSON.stringify(payload.credentialSubject?.type)}`);
  }

  if (errors.length === 0 && typeof header.kid === "string") {
    const card = options.ctx.cards[payload.iss];
    if (!card) {
      errors.push(`no C1 credential for status list issuer ${payload.iss}`);
    } else {
      try {
        const cardPayload = decodeLayerCredential(card);
        if (cardPayload.seshat.layer !== "C1_core_identity" || cardPayload.iss !== payload.iss) {
          errors.push(`the card for ${payload.iss} is not that DID's own C1 credential`);
        } else {
          const { did, fragment } = parseKeyId(header.kid);
          if (did !== payload.iss) errors.push(`kid names ${did} but the list is issued by ${payload.iss}`);
          const record = findKey(cardPayload.layer as C1CoreIdentity, fragment, { at: instantOf(payload.iat) });
          if (!record) {
            errors.push(`key ${fragment} is not in ${payload.iss}'s archive`);
          } else if (record.role !== "verification") {
            // A list is a statement by the issuer about its own credentials; only the verification
            // key speaks for the issuer, exactly as the issuer API and the trust-list verifier say.
            errors.push(`the status list is signed by ${fragment}, which is not a verification key`);
          } else {
            await compactVerify(options.credential, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
          }
        }
      } catch (error) {
        errors.push(`status list signature does not verify: ${error instanceof Error ? error.message : "?"}`);
      }
    }
  }

  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (payload.iat !== undefined && !isDateSeconds(payload.iat)) {
    errors.push("status list iat is not a date a verifier can read");
  }
  if (payload.nbf !== undefined && !isDateSeconds(payload.nbf)) {
    errors.push("status list nbf is not a date a verifier can read");
  }
  if (!isDateSeconds(payload.exp)) {
    errors.push("status list has no exp");
  } else if (nowSeconds > payload.exp + skew) {
    errors.push(`status list expired at ${isoText(payload.exp)}`);
  }
  if (isDateSeconds(payload.nbf) && payload.nbf > nowSeconds + skew) {
    errors.push(`status list is not valid until ${isoText(payload.nbf)}`);
  }

  // The verifier's freshness rule, not the issuer's. A list that is still inside its own
  // validity window can be far too old for a relying party that wants an answer from the
  // last few minutes, and that party has no way to demand it unless the check lives here.
  const ageSeconds =
    isDateSeconds(payload.iat) ? nowSeconds - payload.iat : Number.NaN;
  if (options.maxAgeSeconds !== undefined) {
    const limit = options.maxAgeSeconds;
    if (!Number.isFinite(limit) || limit <= 0) {
      errors.push(`this verifier's freshness policy is not a positive number of seconds: ${String(limit)}`);
    } else if (!isDateSeconds(payload.iat)) {
      errors.push(
        `status list has no iat, so this verifier cannot check it against its ${limit}s freshness policy`,
      );
    } else if (ageSeconds > limit) {
      errors.push(
        `status list is stale: issued at ${isoText(payload.iat)}, ${ageSeconds}s old; this verifier accepts a list no older than ${limit}s`,
      );
    }
  }

  // The serial, checked before anything is decompressed: a list that is older than one this
  // verifier already saw is refused whatever it contains.
  const serial =
    typeof payload.credentialSubject?.serial === "number" && Number.isInteger(payload.credentialSubject.serial)
      ? payload.credentialSubject.serial
      : null;
  if (serial === null) {
    errors.push("the status list has no serial, so a replay of an older list could not be detected");
  } else if (serial < 1) {
    errors.push(`the status list serial ${serial} is not a positive integer: a serial starts at 1`);
  } else if (options.lastSeenSerial !== undefined && serial < options.lastSeenSerial) {
    errors.push(
      `the status list serial ${serial} is older than the ${options.lastSeenSerial} this verifier already saw from ${payload.iss}: a replayed status list is refused`,
    );
  }
  // Same serial, different signed content: one of the two is a rollback or a forked list, and a
  // verifier that kept only the number would accept whichever arrived second.
  const digest = hashOf(payload);
  if (
    serial !== null &&
    serial === options.lastSeenSerial &&
    options.lastSeenDigest !== undefined &&
    options.lastSeenDigest !== digest
  ) {
    errors.push(
      `the status list at serial ${serial} has different signed content from the list this verifier already read from ${payload.iss}: one serial is one list`,
    );
  }

  let bits: Uint8Array | null = null;
  if (errors.length > 0) {
    // Nothing is decompressed until the list has passed every check above, signature included.
    // Decompressing first is what let an unsigned list cost the verifier memory.
    errors.push("encodedList was not read: the list did not verify");
  } else {
    try {
      bits = decodeBitstring(payload.credentialSubject?.encodedList ?? "");
      if (bits.length === 0) errors.push("decoded bitstring must contain at least one byte");
    } catch (error) {
      errors.push(error instanceof Error ? error.message : "encodedList does not decode");
    }
  }

  if (errors.length > 0 || bits === null) return { valid: false, errors, list: null };

  return {
    valid: true,
    errors: [],
    list: {
      id: typeof payload.jti === "string" ? payload.jti : "",
      issuer: payload.iss,
      purpose: payload.seshat.statusPurpose,
      serial,
      size: bits.length * 8,
      bits,
      issuedAt: isoText(payload.iat),
      expiresAt: isoText(payload.exp),
      ageSeconds: Number.isFinite(ageSeconds) ? ageSeconds : 0,
    },
    digest,
  };
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

/** Where a verifier gets a list from. `null` means "this source does not hold it". */
export interface StatusListFetcher {
  readonly name: string;
  fetch(id: string): Promise<string | null>;
}

export class MemoryStatusListFetcher implements StatusListFetcher {
  readonly name = "memory";
  private readonly lists = new Map<string, string>();
  constructor(lists: Record<string, string> | Map<string, string> = {}) {
    const entries = lists instanceof Map ? lists.entries() : Object.entries(lists);
    for (const [id, credential] of entries) this.lists.set(id, credential);
  }
  set(id: string, credential: string): void {
    this.lists.set(id, credential);
  }
  async fetch(id: string): Promise<string | null> {
    return this.lists.get(id) ?? null;
  }
}

/** A list identifier to a filename that is safe on every filesystem. */
export function statusListFileName(id: string): string {
  return `${id.replace(/[^A-Za-z0-9._-]+/g, "_")}.json`;
}

export class FileStatusListFetcher implements StatusListFetcher {
  readonly name: string;
  constructor(private readonly dir: string) {
    this.name = `file:${dir}`;
  }
  async fetch(id: string): Promise<string | null> {
    try {
      return readFileSync(join(this.dir, statusListFileName(id)), "utf8").trim();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw new PassportError(`could not read status list ${id}: ${error instanceof Error ? error.message : "?"}`);
    }
  }
}

/**
 * The wait a verifier can hold, rather than polling on a timer.
 *
 * `fetch` reads a list once. `fetchSince` asks for the list newer than the serial the caller already
 * holds and lets the registry hold the request until it has one: `?since=N&wait=25` answers the
 * moment the registry signs a new list, or with 304 when the wait runs out and nothing changed. A
 * revocation therefore reaches a verifier at the registry's own latency instead of at whatever
 * interval the verifier happened to pick.
 *
 * The wait is bounded by the registry (30 seconds here), so a caller that asks for more is refused
 * rather than quietly given less.
 */
export interface StatusListUpdate {
  changed: boolean;
  /** The list, when it changed. Null on 304. */
  credential: string | null;
  /** The serial the registry says it is serving, when it says. */
  serial: number | null;
}

export class HttpStatusListFetcher implements StatusListFetcher {
  readonly name = "https";
  /**
   * `ca` is what lets a verifier read a list from a registry whose TLS certificate is issued by
   * a private authority — the normal case between two registries that already know each other.
   */
  constructor(
    private readonly options: {
      timeoutMs?: number;
      ca?: string | string[];
      /**
       * The origins this verifier will read a status list from. A verifier that was handed a
       * passport must set this: otherwise the passport chooses what the verifier fetches, and a
       * submitted credential becomes a request-forgery primitive aimed at whatever the verifier
       * can reach (SECURITY-REVIEW 7). `undefined` means "no restriction", which is only right
       * when a person named the URL.
       */
      allowOrigins?: { has(origin: string): boolean };
      /**
       * Called once for every request this fetcher sends, before it is sent. A caller that reports
       * what a verification cost has to count the request where it is made, not where it is asked
       * for: a list already in hand costs nothing, and a list that has to be read costs one.
       */
      onRequest?: () => void;
    } = {},
  ) {}
  /**
   * Refuse a list URL that points inside (federation review, G2).
   *
   * The URL comes out of the credential - `entry.statusListCredential` in a passport someone sent - so it is the
   * cheapest form of the same attack as a trust list naming `127.0.0.1`: no key is broken, the verifier just fetches
   * what the file told it to. The rule and the door are the same ones `registryEndpoint` uses, from the same module,
   * so a local list is refused here for the same reason and allowed only by the same explicit flag.
   */
  private checkAddress(id: string): void {
    const address = classifyRegistryAddress(id);
    if (isLocalAddress(address) && !allowLocalRegistries()) {
      throw new PassportError(
        `status list ${id} names ${address.host}, which is ${addressClassWords(address)}: a status list URL arrives inside the credential being verified, so this verifier will not fetch it`,
      );
    }
  }

  async fetch(id: string): Promise<string | null> {
    if (!/^https?:\/\//.test(id)) {
      throw new PassportError(`status list ${id} is not an HTTP(S) URL, so the HTTPS fetcher cannot read it`);
    }
    this.checkAddress(id);
    if (this.options.allowOrigins) {
      let origin: string;
      try {
        origin = new URL(id).origin;
      } catch {
        throw new PassportError(`status list ${id} is not a URL`);
      }
      if (!this.options.allowOrigins.has(origin)) {
        throw new PassportError(
          `status list ${id} is at ${origin}, which this verifier does not read status lists from: a list is fetched from the registry that publishes it, not from a URL the passport chose`,
        );
      }
    }
    const response = await httpRequest(id, {
      accept: "application/vc+jwt, text/plain, application/json",
      ...(this.options.onRequest !== undefined ? { onRequest: this.options.onRequest } : {}),
      ...(this.options.ca !== undefined ? { ca: this.options.ca } : {}),
      ...(this.options.timeoutMs !== undefined ? { timeoutMs: this.options.timeoutMs } : {}),
    });
    if (response.status === 404) return null;
    if (response.status < 200 || response.status >= 300) {
      throw new PassportError(`status list ${id} returned ${response.status}`);
    }
    return response.body.trim();
  }

  /**
   * Ask for the list newer than `since`, holding the connection for up to `waitSeconds`.
   *
   * The timeout is set past the wait on purpose: the default five seconds would cut a legitimate
   * wait short and report a slow registry as a broken one.
   */
  async fetchSince(id: string, since: number, waitSeconds: number): Promise<StatusListUpdate> {
    if (!/^https?:\/\//.test(id)) {
      throw new PassportError(`status list ${id} is not an HTTP(S) URL, so the HTTPS fetcher cannot read it`);
    }
    this.checkAddress(id);
    if (this.options.allowOrigins) {
      let origin: string;
      try {
        origin = new URL(id).origin;
      } catch {
        throw new PassportError(`status list ${id} is not a URL`);
      }
      if (!this.options.allowOrigins.has(origin)) {
        throw new PassportError(
          `status list ${id} is at ${origin}, which this verifier does not read status lists from: a list is fetched from the registry that publishes it, not from a URL the passport chose`,
        );
      }
    }
    const url = new URL(id);
    url.searchParams.set("since", String(since));
    url.searchParams.set("wait", String(waitSeconds));
    const response = await httpRequest(url.toString(), {
      accept: "application/vc+jwt, text/plain, application/json",
      ...(this.options.onRequest !== undefined ? { onRequest: this.options.onRequest } : {}),
      ...(this.options.ca !== undefined ? { ca: this.options.ca } : {}),
      timeoutMs: this.options.timeoutMs !== undefined ? this.options.timeoutMs : (waitSeconds + 10) * 1000,
    });
    const header = response.headers["x-status-list-serial"];
    const serial = typeof header === "string" && /^[0-9]+$/.test(header) ? Number(header) : null;
    if (response.status === 304) return { changed: false, credential: null, serial };
    if (response.status < 200 || response.status >= 300) {
      throw new PassportError(`status list ${id} returned ${response.status} when asked for a newer serial`);
    }
    return { changed: true, credential: response.body.trim(), serial };
  }
}

export class ChainStatusListFetcher implements StatusListFetcher {
  readonly name: string;
  private readonly fetchers: StatusListFetcher[];
  constructor(fetchers: StatusListFetcher[]) {
    if (fetchers.length === 0) throw new PassportError("a status list fetcher chain needs at least one fetcher");
    this.fetchers = [...fetchers];
    this.name = fetchers.map((fetcher) => fetcher.name).join("+");
  }
  async fetch(id: string): Promise<string | null> {
    let lastError: unknown = null;
    for (const fetcher of this.fetchers) {
      try {
        const found = await fetcher.fetch(id);
        if (found !== null) return found;
      } catch (error) {
        lastError = error;
      }
    }
    if (lastError) throw lastError;
    return null;
  }
}

// ---------------------------------------------------------------------------
// Checking one entry
// ---------------------------------------------------------------------------

export type StatusState =
  | "valid"
  | "revoked"
  | "invalid"
  | "unreachable"
  /** The caller allowed a list the presenter chose. The verdict says so instead of passing it. */
  | "unchecked";

export interface StatusCheckResult {
  state: StatusState;
  listId: string;
  index: number | null;
  detail: string;
  /**
   * How old the list was when it was checked, in seconds, when one was read. The verifier measured
   * this to apply its freshness policy and used to throw it away, so a verdict could not print it
   * (twelfth pass).
   */
  ageSeconds?: number;
}

export interface CheckStatusOptions {
  entry: StatusListEntry;
  fetcher: StatusListFetcher;
  ctx: StatusListKeyContext;
  /**
   * The DID the credential being checked belongs to. A list this DID signed about itself proves
   * nothing — it can always clear its own bit (SECURITY-REVIEW §3).
   */
  subjectDid?: string;
  /**
   * The home registry of that DID, when the passport declares one. Only the home registry's list
   * can revoke a DID homed there, so a list from anywhere else is not the answer.
   */
  homeRegistry?: string | null;
  /**
   * The DID that issued the credential being checked. A third-party layer's list has to be
   * published by that issuer, or by the party its own status entry names: otherwise whoever can
   * serve the list URL can revoke, or un-revoke, a credential they never issued.
   */
  issuerDid?: string;
  now?: Date;
  clockSkewSeconds?: number;
  /** This verifier's freshness policy, in seconds; see `verifyStatusListCredential`. */
  maxAgeSeconds?: number;
  /** Lists already fetched and verified during this verification, keyed by list id. */
  cache?: Map<string, StatusListVerdict>;
  /**
   * The highest serial this verifier has seen from each list issuer, keyed by issuer DID.
   *
   * The map is the verifier's memory and it has to outlive one verification: a replay is only
   * detectable against what was seen before. Callers that keep it across requests get rollback
   * detection; callers that do not still refuse a list with no serial at all.
   */
  seenListSerials?: Map<string, number>;
  /**
   * Accept a subject credential that declares no home registry, so the presenter chose which list
   * may revoke it. Off by default: an unchecked revocation is not a clean one, and the state is
   * reported as `unchecked` so the caller can say so.
   */
  allowUnboundStatusList?: boolean;
  /**
   * The registries this verifier knows, by DID: its own, and the ones on its trust list. A
   * subject credential that declares no home registry is still checkable when the list it names
   * is published by one of these, because then the verifier did not take the presenter's word for
   * who may revoke it.
   */
  knownRegistries?: { has(did: string): boolean };
  /**
   * Whether this is the subject's own credential. Only then is "who may revoke me" a question the
   * presenter is answering for itself; a layer a guild signed declares the guild's list, which is
   * the guild's business.
   */
  subjectCredential?: boolean;
}

/**
 * Check one `credentialStatus` entry.
 *
 * Every way of not getting a trustworthy answer — no list, a list that fails verification, an
 * index outside the list — returns a state that is not `valid`, so a caller that fails closed
 * needs only to ask whether the state is `valid`.
 */
export async function checkStatusEntry(options: CheckStatusOptions): Promise<StatusCheckResult> {
  const { entry, fetcher, ctx } = options;
  const listId = entry?.statusListCredential;
  if (typeof listId !== "string" || listId.length === 0) {
    return { state: "invalid", listId: "", index: null, detail: "status entry names no status list" };
  }
  // A status index is a decimal string of digits: "0x10", " 5 " and "1e3" all survive Number(),
  // and none of them is an index a status list will agree with (SECURITY-REVIEW §8).
  const rawIndex = String(entry.statusListIndex ?? "");
  const index = Number(rawIndex);
  if (!/^(0|[1-9][0-9]*)$/.test(rawIndex) || !Number.isInteger(index) || index < 0) {
    return {
      state: "invalid",
      listId,
      index: null,
      detail: `statusListIndex ${JSON.stringify(entry.statusListIndex)} is not a non-negative integer`,
    };
  }
  // The entry's id is the list and the index joined by `#`. An entry whose id names another index
  // is an entry for another bit, however the two members read on their own.
  if (typeof entry.id === "string" && entry.id !== `${listId}#${index}`) {
    return {
      state: "invalid",
      listId,
      index,
      detail: `the status entry's id ${JSON.stringify(entry.id)} is not ${JSON.stringify(`${listId}#${index}`)}, so it does not name this list and this index`,
    };
  }
  if (entry.statusPurpose !== STATUS_PURPOSE) {
    return { state: "invalid", listId, index, detail: `statusPurpose ${JSON.stringify(entry.statusPurpose)} is not ${STATUS_PURPOSE}` };
  }

  let verdict = options.cache?.get(listId);
  if (!verdict) {
    let credential: string | null;
    try {
      credential = await fetcher.fetch(listId);
    } catch (error) {
      return {
        state: "unreachable",
        listId,
        index,
        detail: `could not fetch ${listId}: ${error instanceof Error ? error.message : "?"}`,
      };
    }
    if (credential === null) {
      return { state: "unreachable", listId, index, detail: `no source holds the status list ${listId}` };
    }
    // What this verifier already saw from the list's issuer, read before the list is trusted:
    // the serial is inside the signed payload, so it is safe to look at only after verification,
    // and it is compared there.
    const issuerOf = ((): string | null => {
      try {
        return decodeStatusListCredential(credential).iss ?? null;
      } catch {
        return null;
      }
    })();
    const lastSeenSerial =
      issuerOf !== null ? options.seenListSerials?.get(issuerOf) : undefined;
    // The digest this verifier holds for that serial, kept beside the number so a republication at
    // the same serial is not read as a rollback and a rollback is not read as a republication.
    const lastSeenDigest =
      issuerOf !== null && lastSeenSerial !== undefined
        ? options.seenListSerials
          ? observationsForLegacySerials(options.seenListSerials).get(issuerOf)?.digest ?? undefined
          : undefined
        : undefined;
    verdict = await verifyStatusListCredential({
      credential,
      ctx,
      ...(options.now ? { now: options.now } : {}),
      ...(options.clockSkewSeconds !== undefined ? { clockSkewSeconds: options.clockSkewSeconds } : {}),
      ...(options.maxAgeSeconds !== undefined ? { maxAgeSeconds: options.maxAgeSeconds } : {}),
      ...(lastSeenSerial !== undefined ? { lastSeenSerial } : {}),
      ...(lastSeenDigest !== undefined ? { lastSeenDigest } : {}),
    });
    options.cache?.set(listId, verdict);
  }

  const ageSeconds = verdict.list && Number.isFinite(verdict.list.ageSeconds) ? verdict.list.ageSeconds : undefined;
  if (!verdict.valid || !verdict.list) {
    return {
      state: "invalid",
      listId,
      index,
      detail: `status list ${listId} did not verify: ${verdict.errors.join("; ")}`,
    };
  }
  // Who signed the list decides whether it means anything. A list the subject signed about
  // itself is the subject vouching for its own good standing, and a list from a party that is not
  // the DID's home registry is not the list that can revoke it (SECURITY-REVIEW §3).
  if (options.subjectDid !== undefined && verdict.list.issuer === options.subjectDid) {
    return {
      state: "invalid",
      listId,
      index,
      detail: `the status list at ${listId} is signed by ${verdict.list.issuer}, which is the DID it is about: a subject can always publish a list that clears its own bit, so this proves nothing`,
    };
  }
  if (
    options.subjectCredential === true &&
    options.subjectDid !== undefined &&
    verdict.list.issuer !== options.subjectDid &&
    !options.homeRegistry &&
    !(options.knownRegistries?.has(verdict.list.issuer) ?? false)
  ) {
    // No home registry: the presenter named the only authority that can take this DID out of
    // circulation, and nothing else in the passport contradicts it (SECURITY-REVIEW-CRYPTO-STATE 8).
    if (options.allowUnboundStatusList) {
      return {
        state: "unchecked",
        listId,
        index,
        detail: `this DID declares no home registry, so ${verdict.list.issuer} is the list the presenter chose: not checked (explicitly allowed)`,
      };
    }
    return {
      state: "invalid",
      listId,
      index,
      detail: `this DID declares no home registry, so the list at ${listId} is one the presenter chose: a status is checked where the verifier looks, not where the presenter points`,
    };
  }
  if (
    options.subjectCredential !== true &&
    typeof options.issuerDid === "string" &&
    verdict.list.issuer !== options.issuerDid
  ) {
    // A layer another party signed declares that party's list. The one exception is a list the
    // credential itself names by DID: the issuer wrote that name into its own signed entry, so the
    // publisher is one it chose. Anyone else serving that URL is not a party to this credential.
    const named = listId.split("#")[0] as string;
    if (verdict.list.issuer !== named) {
      // A DID-form identifier names a publisher. A URL-form one names a place: it says nothing about
      // who may answer for the bit, so the only publisher a URL can carry is the credential's own
      // issuer. Saying "the party its entry names" about a URL was the confusion this line had.
      const detail = isDidSeshat(named)
        ? `${listId} is served by ${verdict.list.issuer}, which is neither the issuer of this credential (${String(options.issuerDid)}) nor the DID its status entry names (${named}): a list from anyone else can revoke a credential they never issued`
        : `${listId} is a URL, so the status entry names a place and no publisher: a list reached there can only be the credential's issuer's own, and this one is served by ${verdict.list.issuer}`;
      return { state: "invalid", listId, index, detail };
    }
  }
  if (
    options.subjectCredential !== true &&
    typeof options.issuerDid === "string" &&
    verdict.list.issuer !== options.issuerDid &&
    options.ctx.presenterCards?.has(verdict.list.issuer) === true
  ) {
    // The publisher is a distinct party and the only card this verifier has for it came with the
    // passport. Verifying the list against that card would say the presenter signed its own
    // all-clear: nothing binds a card to a DID except a source the verifier chose.
    return {
      state: "invalid",
      listId,
      index,
      detail: `the card for ${verdict.list.issuer} came with the passport, and nothing binds a card to a DID except a source the verifier trusts: a presenter-supplied publisher card cannot decide whether a credential ${String(options.issuerDid)} issued is revoked`,
    };
  }
  if (options.homeRegistry && verdict.list.issuer !== options.homeRegistry) {
    return {
      state: "invalid",
      listId,
      index,
      detail: `the status entry names a list issued by ${verdict.list.issuer}, but this DID's home registry is ${options.homeRegistry}: only the home registry's own list can take this DID out of circulation`,
    };
  }
  if (verdict.list.id !== "" && verdict.list.id !== listId) {
    return {
      state: "invalid",
      listId,
      index,
      detail: `the list at ${listId} is actually ${verdict.list.id}`,
    };
  }
  // Only now, with the list verified, authorised for this credential, matched to the identifier it
  // was requested under, and its bit read, does the answer say anything about what this verifier has
  // seen. The comparison and the write sit in one synchronous block after the last await, so two
  // concurrent checks cannot interleave between them and leave the high-water mark lower than a
  // serial that was accepted.
  const remember = (): void => {
    const seen = options.seenListSerials;
    const serial = verdict.list?.serial ?? null;
    if (!seen || serial === null) return;
    const issuer = verdict.list?.issuer ?? null;
    if (issuer === null) return;
    const held = seen.get(issuer);
    if (held === undefined || serial > held) seen.set(issuer, serial);
    // The number is what a legacy caller shares; the digest is what makes it a list rather than a
    // count. Kept for the highest serial only, which is the one a later check compares against.
    const observations = observationsForLegacySerials(seen);
    const known = observations.get(issuer);
    if (known === undefined || serial > known.serial) {
      observations.set(issuer, { serial, digest: verdict.digest ?? null });
    }
  };
  try {
    const revoked = bitAt(verdict.list.bits, index);
    remember();
    return revoked
      ? { ...(ageSeconds !== undefined ? { ageSeconds } : {}), state: "revoked", listId, index, detail: `revoked: bit ${index} of ${listId} is set` }
      : { ...(ageSeconds !== undefined ? { ageSeconds } : {}), state: "valid", listId, index, detail: `not revoked: bit ${index} of ${listId} is clear` };
  } catch (error) {
    return {
      state: "invalid",
      listId,
      index,
      detail: error instanceof Error ? error.message : "index is outside the list",
    };
  }
}

/** Build the status entry a credential carries. */
export function statusEntry(listId: string, index: number): StatusListEntry {
  if (!Number.isInteger(index) || index < 0) {
    throw new PassportError(`status list index must be a non-negative integer, got ${index}`);
  }
  return {
    id: `${listId}#${index}`,
    type: STATUS_ENTRY_TYPE,
    statusPurpose: STATUS_PURPOSE,
    statusListIndex: String(index),
    statusListCredential: listId,
  };
}

/** A list plus the edit that revokes one index, for the CLI and for tests. */
export async function revokeInList(options: {
  credential: string;
  index: number;
  issuerDid: string;
  issuerKey: AgentKeyPair;
  now?: Date;
  validForSeconds?: number;
}): Promise<string> {
  const payload = decodeStatusListCredential(options.credential);
  if (payload.iss !== options.issuerDid) {
    throw new PassportError(`the list belongs to ${payload.iss}, not ${options.issuerDid}`);
  }
  const bits = decodeBitstring(payload.credentialSubject.encodedList);
  setBit(bits, options.index, true);
  const now = options.now ?? new Date();
  const iat = Math.floor(now.getTime() / 1000);
  const next: BitstringStatusListCredentialPayload = {
    ...payload,
    nbf: iat,
    iat,
    exp: iat + (options.validForSeconds ?? DEFAULT_STATUS_LIST_VALIDITY_SECONDS),
    credentialSubject: { ...payload.credentialSubject, encodedList: encodeBitstring(bits) },
  };
  const key = await signingKey(options.issuerKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(next)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.issuerDid, options.issuerKey.keyId),
    })
    .sign(key);
}

/** Every index set in a list, for reporting. */
export function revokedIndexes(list: DecodedStatusList): number[];
/** The same, for a caller that has decoded the bits and nothing else (a watch that reports what moved). */
export function revokedIndexes(list: Pick<DecodedStatusList, "bits" | "size">): number[];
export function revokedIndexes(list: Pick<DecodedStatusList, "bits" | "size">): number[] {
  const out: number[] = [];
  for (let index = 0; index < list.size; index += 1) {
    if (bitAt(list.bits, index)) out.push(index);
  }
  return out;
}
