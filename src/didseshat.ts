// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { createHash } from "node:crypto";
import type { AnyKeyRole, Jwk, KeyRole } from "./types.js";

/**
 * The `did:seshat` identifier:
 *
 *   did:seshat:<sha3-256(agent_entropy)>, lowercase hex
 *
 * KRS-006 §4.1 writes this same identifier under the name did:kemet. The derivation is
 * unchanged and only the namespace differs: Seshat is the project name that stays.
 * The method itself (a DID document and a resolution path) is not specified yet — see
 * docs/SPEC.md §3, open item, and §10.
 *
 * The identifier comes from entropy, not from a key, which is the whole point: keys rotate
 * (R-007) while the DID stays fixed for the agent's life (R-008). v0.1's `did:key` made
 * the identifier *be* the key, so rotation was indistinguishable from becoming a
 * different agent.
 *
 * Keys are addressed by fragment: `did:seshat:<hash>#verification-1`. The fragment names a
 * role and a generation, and C1's `key_archive` maps it to the public key.
 */

const DID_PREFIX = "did:seshat:";
const DID_PATTERN = /^did:seshat:[0-9a-f]{64}$/;
const KEY_ID_PATTERN = /^(verification|assertion|agreement|recovery)-(\d+)$/;

const MULTIBASE_BASE58BTC = "z";
/** Multicodec codes: ed25519-pub and x25519-pub, varint-encoded. */
const MULTICODEC: Record<AnyKeyRole, { prefix: Uint8Array; type: string; jwkCrv: string }> = {
  verification: { prefix: Uint8Array.from([0xed, 0x01]), type: "Ed25519VerificationKey2020", jwkCrv: "Ed25519" },
  assertion: { prefix: Uint8Array.from([0xed, 0x01]), type: "Ed25519VerificationKey2020", jwkCrv: "Ed25519" },
  agreement: { prefix: Uint8Array.from([0xec, 0x01]), type: "X25519KeyAgreementKey2020", jwkCrv: "X25519" },
  // The recovery key is Ed25519 like the other signing keys: it signs a rotation, which is a
  // statement, and it needs no key agreement.
  recovery: { prefix: Uint8Array.from([0xed, 0x01]), type: "Ed25519VerificationKey2020", jwkCrv: "Ed25519" },
};

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_INDEX: Record<string, number> = Object.fromEntries(
  [...BASE58_ALPHABET].map((ch, i) => [ch, i]),
);

export function base58btcEncode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";

  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;

  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i] as number;
    for (let j = 0; j < digits.length; j += 1) {
      carry += (digits[j] as number) << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += BASE58_ALPHABET[digits[i] as number];
  }
  return out;
}

export function base58btcDecode(text: string): Uint8Array {
  if (text.length === 0) return new Uint8Array(0);

  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros += 1;

  const bytes: number[] = [];
  for (let i = zeros; i < text.length; i += 1) {
    const ch = text[i] as string;
    const value = BASE58_INDEX[ch];
    if (value === undefined) {
      throw new Error(`base58btc: invalid character ${JSON.stringify(ch)}`);
    }
    let carry = value;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += (bytes[j] as number) * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[out.length - 1 - i] = bytes[i] as number;
  }
  return out;
}

/** Multibase base58btc with the multicodec prefix for the role, as C1 stores it. */
export function publicKeyToMultibase(rawPublicKey: Uint8Array, role: AnyKeyRole): string {
  if (rawPublicKey.length !== 32) {
    throw new Error(`key: ${role} public key must be 32 bytes, got ${rawPublicKey.length}`);
  }
  const prefix = MULTICODEC[role].prefix;
  const prefixed = new Uint8Array(prefix.length + rawPublicKey.length);
  prefixed.set(prefix, 0);
  prefixed.set(rawPublicKey, prefix.length);
  return MULTIBASE_BASE58BTC + base58btcEncode(prefixed);
}

export interface DecodedKey {
  role: AnyKeyRole;
  raw: Uint8Array;
}

/** Inverse of {@link publicKeyToMultibase}, for either Ed25519 or X25519. */
export function multibaseToPublicKey(multibase: string): DecodedKey {
  if (!multibase.startsWith(MULTIBASE_BASE58BTC)) {
    throw new Error(`key: unsupported multibase prefix in ${JSON.stringify(multibase)}`);
  }
  const decoded = base58btcDecode(multibase.slice(1));
  if (decoded.length !== 34) {
    throw new Error(`key: expected 34 bytes of multicodec+key, got ${decoded.length}`);
  }
  const [hi, lo] = [decoded[0], decoded[1]];
  const role: AnyKeyRole | null =
    hi === 0xed && lo === 0x01 ? "verification" : hi === 0xec && lo === 0x01 ? "agreement" : null;
  if (role === null) {
    throw new Error("key: multicodec is neither ed25519-pub (0xed01) nor x25519-pub (0xec01)");
  }
  return { role, raw: decoded.slice(2) };
}

/** The key type string the schema uses for a role. */
export function keyTypeFor(role: AnyKeyRole): string {
  return MULTICODEC[role].type;
}

/** JWK for a stored multibase key, for jose. */
export function publicJwkFromMultibase(multibase: string): Jwk {
  const { role, raw } = multibaseToPublicKey(multibase);
  return {
    kty: "OKP",
    crv: MULTICODEC[role].jwkCrv,
    x: Buffer.from(raw).toString("base64url"),
  };
}

/**
 * `did:seshat:<sha3-256(entropy)>` from exactly 32 bytes of agent entropy.
 *
 * Exactly, not at least: the second implementation (`implementations/python/seshat/did.py`) refuses anything but 32,
 * so a longer value accepted here would produce a DID that one implementation can derive and the other cannot - the
 * two would disagree about which identifiers exist. 32 bytes is what the schema says the commitment is over.
 */
export function didFromEntropy(entropy: Uint8Array): string {
  if (entropy.length !== 32) {
    throw new Error(`did:seshat: entropy must be exactly 32 bytes, got ${entropy.length}`);
  }
  return DID_PREFIX + createHash("sha3-256").update(entropy).digest("hex");
}

export function isDidSeshat(value: unknown): value is string {
  return typeof value === "string" && DID_PATTERN.test(value);
}

const BARE_DID = /^did:([a-z0-9]+):(.+)$/;
const METHOD_ID_PART = /^(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*$/;

/**
 * A bare DID, never a DID URL. Foreign methods are checked against DID Core's generic syntax;
 * their method-specific semantics are not interpreted here. Seshat uses its exact method syntax.
 */
export function isDid(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = BARE_DID.exec(value);
  if (match === null) return false;
  if (match[1] === "seshat") return isDidSeshat(value);
  const parts = (match[2] as string).split(":");
  return parts.at(-1) !== "" && parts.every((part) => METHOD_ID_PART.test(part));
}

export function keyFragment(role: AnyKeyRole, generation: number): string {
  if (!Number.isInteger(generation) || generation < 1) {
    throw new Error(`key: generation must be a positive integer, got ${generation}`);
  }
  return `${role}-${generation}`;
}

export function keyIdFor(did: string, fragment: string): string {
  return `${did}#${fragment}`;
}

export function parseKeyId(kid: string): { did: string; fragment: string } {
  const hashIndex = kid.indexOf("#");
  if (hashIndex === -1) {
    throw new Error(`kid must be "<did>#<role>-<n>", got ${JSON.stringify(kid)}`);
  }
  const did = kid.slice(0, hashIndex);
  const fragment = kid.slice(hashIndex + 1);
  if (!isDidSeshat(did)) {
    throw new Error(`kid must reference a did:seshat identifier, got ${JSON.stringify(did)}`);
  }
  if (!KEY_ID_PATTERN.test(fragment)) {
    throw new Error(`kid fragment must be "<role>-<n>", got ${JSON.stringify(fragment)}`);
  }
  return { did, fragment };
}

/** The role a key id names, without resolving the key. */
export function roleOfFragment(fragment: string): AnyKeyRole {
  const match = KEY_ID_PATTERN.exec(fragment);
  if (!match) {
    throw new Error(`key: bad key id ${JSON.stringify(fragment)}`);
  }
  return match[1] as AnyKeyRole;
}
