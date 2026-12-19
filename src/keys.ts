// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { generateKeyPairSync, randomBytes } from "node:crypto";
import { importJWK, type CryptoKey as JoseKey } from "jose";
import { didFromEntropy, keyFragment, publicKeyToMultibase } from "./didseshat.js";
import { KEY_ROLES, type AgentIdentity, type AgentKeyPair, type AnyKeyRole, type Jwk, type KeyRole } from "./types.js";

/** Version of the on-disk identity file. */
export const KEY_FILE_VERSION = 2;

export interface AgentKeyFile {
  seshat_key_version: number;
  did: string;
  /** Base64url of the entropy the DID was derived from. Private. */
  entropy: string;
  keys: Record<
    KeyRole,
    {
      key_id: string;
      public_key_multibase: string;
      publicKeyJwk: Jwk;
      privateKeyJwk: Jwk;
    }
  > & {
    /** Present only when the identity declared a recovery key (SPEC §3). */
    recovery?: {
      key_id: string;
      public_key_multibase: string;
      publicKeyJwk: Jwk;
      privateKeyJwk: Jwk;
    };
  };
  created_at: string;
}

function rawFromJwk(jwk: Jwk): Uint8Array {
  if (jwk.kty !== "OKP" || typeof jwk.x !== "string") {
    throw new Error("key: expected an OKP JWK with an 'x' coordinate");
  }
  const raw = Buffer.from(jwk.x, "base64url");
  if (raw.length !== 32) {
    throw new Error(`key: public key must be 32 bytes, got ${raw.length}`);
  }
  return new Uint8Array(raw);
}

/** A fresh keypair for one role, in one generation. */
export function newKeyPair(role: AnyKeyRole, generation: number): AgentKeyPair {
  const { publicKey, privateKey } =
    role === "agreement"
      ? generateKeyPairSync("x25519")
      : generateKeyPairSync("ed25519");
  const publicKeyJwk = publicKey.export({ format: "jwk" }) as Jwk;
  const privateKeyJwk = privateKey.export({ format: "jwk" }) as Jwk;
  return {
    role,
    keyId: keyFragment(role, generation),
    publicKeyMultibase: publicKeyToMultibase(rawFromJwk(publicKeyJwk), role),
    privateKeyJwk,
    publicKeyJwk,
  };
}

/**
 * Create an agent: 32 bytes of entropy fix the DID, then one key of each role.
 * The DID cannot be recomputed from the keys, and the keys can be replaced without
 * touching the DID.
 */
export function generateAgentIdentity(options: { recovery?: boolean } = {}): AgentIdentity {
  const entropy = randomBytes(32);
  const keys = {} as AgentIdentity["keys"];
  for (const role of KEY_ROLES) {
    keys[role] = newKeyPair(role, 1);
  }
  // A recovery key is generated only when it is asked for: a key nobody meant to have is another
  // key to lose, and it is the one key that can authorise a rotation.
  if (options.recovery === true) keys.recovery = newKeyPair("recovery", 1);
  return { did: didFromEntropy(entropy), entropy: entropy.toString("base64url"), keys };
}

export function keyFileFromIdentity(identity: AgentIdentity, now: Date = new Date()): AgentKeyFile {
  const keys = {} as AgentKeyFile["keys"];
  const roles: AnyKeyRole[] = identity.keys.recovery ? [...KEY_ROLES, "recovery"] : [...KEY_ROLES];
  for (const role of roles) {
    const pair = role === "recovery" ? (identity.keys.recovery as AgentKeyPair) : identity.keys[role];
    keys[role] = {
      key_id: pair.keyId,
      public_key_multibase: pair.publicKeyMultibase,
      publicKeyJwk: pair.publicKeyJwk,
      privateKeyJwk: pair.privateKeyJwk,
    };
  }
  return {
    seshat_key_version: KEY_FILE_VERSION,
    did: identity.did,
    entropy: identity.entropy,
    keys,
    created_at: now.toISOString(),
  };
}

/** Rebuild an identity from a key file, re-deriving the DID so a swapped entropy fails. */
export function identityFromFile(file: AgentKeyFile): AgentIdentity {
  if (file.seshat_key_version !== KEY_FILE_VERSION) {
    throw new Error(`key: unsupported key file version ${String(file.seshat_key_version)}`);
  }
  const entropy = Buffer.from(file.entropy, "base64url");
  const did = didFromEntropy(new Uint8Array(entropy));
  if (file.did !== did) {
    throw new Error(`key: stored did ${file.did} does not match its entropy (${did})`);
  }
  const keys = {} as AgentIdentity["keys"];
  const roles: AnyKeyRole[] = file.keys.recovery ? [...KEY_ROLES, "recovery"] : [...KEY_ROLES];
  for (const role of roles) {
    const stored = role === "recovery" ? file.keys.recovery : file.keys[role];
    if (!stored) throw new Error(`key: key file is missing the ${role} key`);
    if (typeof stored.privateKeyJwk.d !== "string") {
      throw new Error(`key: the ${role} entry has no private key material`);
    }
    const derived = publicKeyToMultibase(rawFromJwk(stored.publicKeyJwk), role);
    if (derived !== stored.public_key_multibase) {
      throw new Error(`key: the ${role} public key does not match its stored multibase`);
    }
    keys[role] = {
      role,
      keyId: stored.key_id,
      publicKeyMultibase: stored.public_key_multibase,
      privateKeyJwk: stored.privateKeyJwk,
      publicKeyJwk: stored.publicKeyJwk,
    };
  }
  return { did, entropy: file.entropy, keys };
}

/** Import a private key for signing with jose. */
export async function signingKey(pair: AgentKeyPair): Promise<JoseKey> {
  const alg = pair.role === "agreement" ? "ECDH-ES" : "EdDSA";
  return (await importJWK(pair.privateKeyJwk, alg)) as JoseKey;
}
