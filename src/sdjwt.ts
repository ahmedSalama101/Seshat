// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * SD-JWT selective disclosure primitives (RFC 9901), stage 1.
 *
 * Nothing here issues or verifies a credential. These are the pieces the rest of the work is built
 * from: disclosures and their digests, the compact serialization, the `sd_hash` a key binding is
 * signed over, and the key binding itself.
 *
 * The hash function for disclosures is SHA-256, which is RFC 9901's default, and it is deliberately
 * not the SHA3-256 used for layer and passport hashes. A presentation is meant to be readable by an
 * off-the-shelf SD-JWT verifier, and a non-default `_sd_alg` is what makes it unreadable. The
 * passport's own hashes are untouched.
 *
 * A disclosure is the base64url of a JSON array: `[salt, name, value]` for an object property,
 * `[salt, value]` for an array element. Its digest is the base64url of the hash of the *encoded
 * disclosure*, so whitespace or key order in the JSON never matters: what the issuer signed is the
 * string, not the object.
 */

import { createHash, randomBytes } from "node:crypto";
import { CompactSign, compactVerify, importJWK } from "jose";
import { PassportError } from "./issue.js";
import type { Jwk } from "./types.js";

/** The one digest algorithm this implementation accepts. */
export const SD_ALG = "sha-256" as const;
export type SdAlg = typeof SD_ALG;

/** Claim names RFC 9901 reserves, which a disclosure may not use. */
const RESERVED_NAMES = new Set(["_sd", "_sd_alg", "..."]);

export interface SdDisclosure {
  /** The encoded disclosure, exactly as it travels. */
  disclosure: string;
  salt: string;
  /** The claim name, or null for an array element disclosure. */
  name: string | null;
  value: unknown;
}

function sha256Base64url(input: string): string {
  return createHash("sha256").update(Buffer.from(input, "utf8")).digest("base64url");
}

/** 128 bits of randomness, base64url, which is RFC 9901's recommended salt. */
export function randomSalt(): string {
  return randomBytes(16).toString("base64url");
}

/**
 * A disclosure for one claim.
 *
 * The salt must be fresh per claim: two claims sharing a salt leak that they were disclosed
 * together, and a reused salt lets one disclosure be matched against another's digest.
 */
export function makeDisclosure(name: string | null, value: unknown, salt?: string): SdDisclosure {
  if (name !== null && RESERVED_NAMES.has(name)) {
    throw new PassportError(`${JSON.stringify(name)} is reserved by RFC 9901 and cannot be disclosed selectively`);
  }
  const usedSalt = salt ?? randomSalt();
  if (typeof usedSalt !== "string" || usedSalt.length < 16) {
    throw new PassportError("a disclosure salt must be at least 16 base64url characters (128 bits)");
  }
  const array = name === null ? [usedSalt, value] : [usedSalt, name, value];
  const disclosure = Buffer.from(JSON.stringify(array), "utf8").toString("base64url");
  return { disclosure, salt: usedSalt, name, value };
}

/** The digest of an encoded disclosure, as it appears in `_sd` or `...`. */
export function disclosureDigest(disclosure: string, alg: SdAlg = SD_ALG): string {
  if (alg !== SD_ALG) throw new PassportError(`unsupported _sd_alg ${JSON.stringify(alg)}: this implementation accepts ${SD_ALG}`);
  return sha256Base64url(disclosure);
}

/** Read an encoded disclosure back. Throws when it is not one. */
export function parseDisclosure(disclosure: string): SdDisclosure {
  if (typeof disclosure !== "string" || disclosure.length === 0) {
    throw new PassportError("a disclosure is a non-empty base64url string");
  }
  let decoded: string;
  try {
    decoded = Buffer.from(disclosure, "base64url").toString("utf8");
  } catch {
    throw new PassportError("a disclosure is not valid base64url");
  }
  let array: unknown;
  try {
    array = JSON.parse(decoded);
  } catch {
    throw new PassportError("a disclosure does not decode to JSON");
  }
  if (!Array.isArray(array) || (array.length !== 2 && array.length !== 3)) {
    throw new PassportError("a disclosure is a JSON array of [salt, value] or [salt, name, value]");
  }
  const [salt, second, third] = array as [unknown, unknown, unknown?];
  if (typeof salt !== "string" || salt.length === 0) {
    throw new PassportError("a disclosure salt must be a non-empty string");
  }
  if (array.length === 2) {
    return { disclosure, salt, name: null, value: second };
  }
  if (typeof second !== "string") {
    throw new PassportError("a disclosure's claim name must be a string");
  }
  if (RESERVED_NAMES.has(second)) {
    throw new PassportError(`${JSON.stringify(second)} is reserved by RFC 9901 and cannot be disclosed selectively`);
  }
  return { disclosure, salt, name: second, value: third };
}

/**
 * The compact form: the issuer's JWT, then each disclosure followed by a tilde, then the optional
 * key binding JWT.
 *
 * The trailing tilde is required even with no disclosures and no key binding. RFC 9901 says so, and
 * a parser that tolerates its absence accepts two byte strings for one presentation.
 */
export function serializeSdJwt(parts: { issuerJwt: string; disclosures: string[]; keyBindingJwt?: string | null }): string {
  const head = `${parts.issuerJwt}~${parts.disclosures.map((disclosure) => `${disclosure}~`).join("")}`;
  return parts.keyBindingJwt ? `${head}${parts.keyBindingJwt}` : head;
}

export interface ParsedSdJwt {
  issuerJwt: string;
  disclosures: string[];
  keyBindingJwt: string | null;
  /** The exact bytes the `sd_hash` is computed over: everything before the key binding JWT. */
  signedPart: string;
}

/** Read the compact form back. Throws when it is malformed rather than guessing at the parts. */
export function parseSdJwt(compact: string): ParsedSdJwt {
  if (typeof compact !== "string" || compact.length === 0) throw new PassportError("an SD-JWT is a non-empty string");
  const firstTilde = compact.indexOf("~");
  if (firstTilde < 0) throw new PassportError("an SD-JWT has no disclosures: the trailing tilde is missing");
  const issuerJwt = compact.slice(0, firstTilde);
  if (issuerJwt.split(".").length !== 3) throw new PassportError("the first part of an SD-JWT is not a compact JWT");
  const rest = compact.slice(firstTilde + 1);
  const parts = rest.split("~");
  const last = parts[parts.length - 1] as string;
  const disclosures = parts.slice(0, -1);
  const keyBindingJwt = last.length > 0 ? last : null;
  const signedPart = `${issuerJwt}~${disclosures.map((disclosure) => `${disclosure}~`).join("")}`;
  return { issuerJwt, disclosures, keyBindingJwt, signedPart };
}

/**
 * The `sd_hash` a key binding JWT carries: the hash of the issuer JWT and the disclosures the holder
 * selected, in the exact serialized form, so a presentation cannot be re-assembled with other
 * disclosures under the same binding.
 */
export function sdHash(issuerJwt: string, disclosures: string[], alg: SdAlg = SD_ALG): string {
  const signed = `${issuerJwt}~${disclosures.map((disclosure) => `${disclosure}~`).join("")}`;
  if (alg !== SD_ALG) throw new PassportError(`unsupported _sd_alg ${JSON.stringify(alg)}`);
  return sha256Base64url(signed);
}

export interface KeyBindingOptions {
  issuerJwt: string;
  disclosures: string[];
  /** The holder's private key: the key the credential names in `cnf`. */
  holderKey: Jwk;
  /** The verifier this presentation is for. */
  aud: string;
  /** Challenge supplied by the verifier, echoed back in the binding. */
  nonce?: string;
  /** Compatibility only: sign a binding without a verifier challenge. */
  allowNoChallenge?: boolean;
  now?: Date;
}

/** A key binding JWT: proof that the holder of the credential's `cnf` key made this presentation. */
export async function makeKeyBindingJwt(options: KeyBindingOptions): Promise<string> {
  if (typeof options.aud !== "string" || options.aud.length === 0) {
    throw new PassportError("a key binding needs an audience: without one it can be replayed to anyone");
  }
  if (!(typeof options.nonce === "string" && options.nonce.trim().length > 0) &&
      !(options.nonce === undefined && options.allowNoChallenge === true)) {
    throw new PassportError("a key binding requires a verifier-supplied nonce");
  }
  const now = options.now ?? new Date();
  const payload: Record<string, unknown> = {
    iat: Math.floor(now.getTime() / 1000),
    aud: options.aud,
    sd_hash: sdHash(options.issuerJwt, options.disclosures),
    ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
  };
  const key = await importJWK(options.holderKey, "EdDSA");
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "kb+jwt" })
    .sign(key);
}

export interface KeyBindingVerdict {
  ok: boolean;
  problems: string[];
  payload: Record<string, unknown> | null;
}

export interface VerifyKeyBindingOptions {
  keyBindingJwt: string;
  issuerJwt: string;
  disclosures: string[];
  /** The public key the credential names for its holder, as a JWK. */
  holderKey: Jwk;
  /** The verifier's own identity, which `aud` must name. */
  aud: string;
  nonce?: string;
  /** Explicitly skip challenge verification, while still checking audience, binding and age. */
  allowNoChallenge?: boolean;
  now?: Date;
  /** How old an `iat` may be. Defaults to five minutes. */
  maxAgeSeconds?: number;
}

/** Check a key binding JWT against the exact presentation it came with. */
export async function verifyKeyBindingJwt(options: VerifyKeyBindingOptions): Promise<KeyBindingVerdict> {
  const problems: string[] = [];
  const now = options.now ?? new Date();
  const maxAge = options.maxAgeSeconds ?? 300;
  const key = await importJWK(options.holderKey, "EdDSA");
  let payload: Record<string, unknown> | null = null;
  try {
    const verified = await compactVerify(options.keyBindingJwt, key, { algorithms: ["EdDSA"] });
    const typ = verified.protectedHeader.typ;
    if (typ !== "kb+jwt") problems.push(`the key binding is typed ${JSON.stringify(typ)} rather than "kb+jwt"`);
    const parsed = JSON.parse(new TextDecoder().decode(verified.payload)) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      problems.push("the key binding payload is not a JSON object");
    } else {
      payload = parsed as Record<string, unknown>;
    }
  } catch (error) {
    problems.push(`the key binding does not verify under the credential's holder key: ${error instanceof Error ? error.message : "?"}`);
    return { ok: false, problems, payload: null };
  }
  if (payload === null) return { ok: false, problems, payload: null };

  if (payload.aud !== options.aud) {
    problems.push(`the key binding is for ${JSON.stringify(payload.aud)} rather than this verifier (${JSON.stringify(options.aud)})`);
  }
  if (typeof options.nonce === "string" && options.nonce.trim().length > 0) {
    if (payload.nonce !== options.nonce) problems.push("the key binding does not carry the challenge this verifier issued");
  } else if (!(options.nonce === undefined && options.allowNoChallenge === true)) {
    problems.push("the key binding requires a verifier-supplied nonce");
  }
  const expected = sdHash(options.issuerJwt, options.disclosures);
  if (payload.sd_hash !== expected) {
    problems.push("the key binding's sd_hash does not match the disclosures presented with it");
  }
  if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
    problems.push("the key binding carries no usable iat");
  } else {
    const age = Math.floor(now.getTime() / 1000) - payload.iat;
    if (age > maxAge) problems.push(`the key binding is ${age}s old, beyond the ${maxAge}s this verifier accepts`);
    if (age < -60) problems.push("the key binding is dated in the future");
  }
  return { ok: problems.length === 0, problems, payload };
}

export interface ResolvedDisclosures {
  /** The claims that were disclosed, by name. */
  claims: Record<string, unknown>;
  /** The names that were disclosed, in the order they appeared. */
  disclosed: string[];
  /** Digests in `_sd` that no disclosure matched: the claims the holder kept back. */
  hidden: string[];
  problems: string[];
}

/**
 * Apply a set of disclosures to a payload's `_sd` array.
 *
 * A digest left unmatched is not a problem: that is a claim the holder chose not to disclose. What
 * is a problem is a disclosure that matches no digest, a disclosure that names a claim already in the
 * clear (which would let a holder replace an issuer-signed value), and two disclosures for one name.
 */
export function resolveDisclosures(
  payload: Record<string, unknown>,
  disclosures: string[],
  alg: SdAlg = SD_ALG,
): ResolvedDisclosures {
  const problems: string[] = [];
  const claims: Record<string, unknown> = {};
  const disclosed: string[] = [];
  const sd = payload._sd;
  if (sd !== undefined && (!Array.isArray(sd) || sd.some((entry) => typeof entry !== "string"))) {
    problems.push("_sd is not an array of digests");
    return { claims, disclosed, hidden: [], problems };
  }
  const declaredAlg = payload._sd_alg;
  if (declaredAlg !== undefined && declaredAlg !== alg) {
    problems.push(`the credential declares _sd_alg ${JSON.stringify(declaredAlg)}, which this verifier does not accept`);
    return { claims, disclosed, hidden: [], problems };
  }
  // RFC 9901 §4.1: a digest value may occur only once, even across different digest members.
  const allDigests = new Set<string>();
  const visited = new WeakSet<object>();
  const uniqueDigests = (value: unknown): boolean => {
    const todo = [value];
    while (todo.length > 0) {
      const item = todo.pop();
      if (typeof item !== "object" || item === null || visited.has(item)) continue;
      visited.add(item);
      if (!Array.isArray(item)) {
        const obj = item as Record<string, unknown>;
        const values: unknown[] = Array.isArray(obj._sd) ? [...obj._sd] : [];
        if (typeof obj["..."] === "string") values.push(obj["..."]);
        for (const digest of values) {
          if (typeof digest !== "string") continue;
          if (allDigests.has(digest)) return false;
          allDigests.add(digest);
        }
      }
      for (const child of Object.values(item)) todo.push(child);
    }
    return true;
  };
  if (!uniqueDigests(payload)) return { claims: {}, disclosed: [], hidden: [], problems: ["duplicate digest in the SD-JWT"] };
  const digests = new Set((sd as string[] | undefined) ?? []);
  const matched = new Set<string>();
  const names = new Set<string>();

  for (const encoded of disclosures) {
    let parsed: SdDisclosure;
    try {
      parsed = parseDisclosure(encoded);
    } catch (error) {
      problems.push(`a disclosure could not be read: ${error instanceof Error ? error.message : "?"}`);
      continue;
    }
    if (parsed.name === null) {
      problems.push("an array-element disclosure was supplied, which this implementation does not resolve yet");
      continue;
    }
    const digest = disclosureDigest(encoded, alg);
    if (!digests.has(digest)) {
      problems.push(`the disclosure for ${JSON.stringify(parsed.name)} matches no digest in the credential`);
      continue;
    }
    if (matched.has(digest)) {
      problems.push(`the disclosure for ${JSON.stringify(parsed.name)} was supplied twice`);
      continue;
    }
    if (names.has(parsed.name)) {
      problems.push(`two disclosures name ${JSON.stringify(parsed.name)}`);
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(payload, parsed.name)) {
      problems.push(`the disclosure for ${JSON.stringify(parsed.name)} names a claim the credential carries in the clear`);
      continue;
    }
    if (!uniqueDigests(parsed.value)) return { claims: {}, disclosed: [], hidden: [], problems: ["duplicate digest in the SD-JWT"] };
    matched.add(digest);
    names.add(parsed.name);
    claims[parsed.name] = parsed.value;
    disclosed.push(parsed.name);
  }

  const hidden = [...digests].filter((digest) => !matched.has(digest));
  return { claims, disclosed, hidden, problems };
}
