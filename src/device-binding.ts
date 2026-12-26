// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A device bound to the DID, which is half of R-063 and the half that can be built honestly.
 *
 * R-063 asks for two things: a zero-knowledge proof that the entropy behind a DID was never used for
 * a prior one, and a hardware binding. **The hardware binding is here. The proof is not**, and the
 * reason is stated rather than left to a reader to notice: proving "this entropy was
 * never used before" is a statement about the whole history of the world, and a device can attest
 * only that it holds a key. A passkey proves a specific authenticator is bound to the DID and can
 * answer a challenge; it cannot prove the agent's entropy was never seen before, and calling that
 * "unique possession" would be the kind of claim this repository has spent the day removing.
 *
 * What the binding does prove, and why it is worth having:
 *
 *   - **One DID, one device, by a signature.** The binding is a credential signed by the DID's own
 *     verification key, naming the authenticator's credential id and public key, so a verifier can
 *     check that the party holding the DID is also holding a device it registered.
 *   - **A challenge answered by the device, not by the agent's key.** The assertion is signed with the
 *     passkey's key, which lives in the authenticator. An agent that loses its own keys and keeps the
 *     device can still prove the device; one that has copied its keys to a server cannot.
 *   - **A verifier decides how much that is worth.** A binding is a check with a status, like every
 *     other check in this protocol, and a verifier that requires one says so in its policy. Nothing
 *     here makes a passport invalid on its own.
 *
 * The credential shape follows WebAuthn's registration result where it can: the credential id, the
 * public key as a JWK, the AAGUID and the transports are what an authenticator returns, and the
 * attestation object is deliberately not required - a self-attestation from an unknown authenticator
 * proves nothing a verifier can use, and demanding one would push implementers towards pretending.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";
import { fieldOfBytes, fieldToHex, poseidon2 } from "./poseidon2.js";

/** The credential's `typ`, so a JWS for something else cannot be passed off as a binding. */
export const DEVICE_BINDING_TYP = "seshat-device-binding+jws";

/** The assertion's `typ`, which is a different statement from the binding. */
export const DEVICE_ASSERTION_TYP = "seshat-device-assertion+jws";

/** What an authenticator gives back at registration, as much of it as a verifier can use. */
export interface AuthenticatorCredential {
  /** The credential id, base64url. Opaque: this build does not interpret it. */
  credential_id: string;
  /** The credential's public key as a JWK. Ed25519 or P-256; nothing else is accepted. */
  public_key_jwk: Record<string, unknown>;
  /** The authenticator's AAGUID, when it reports one. Null is allowed: many do not. */
  aaguid?: string | null;
  /** How the authenticator is reached, when it says. */
  transports?: string[];
}

/**
 * The tag the device key's hash is derived under, pinned so a second implementation derives the same value.
 * Its ASCII bytes read big endian are the field constant the circuit is compiled with.
 */
export const DEVICE_KEY_TAG = "seshat/pup/device-key/v1";

/** `seshat/pup/device-key/v1` as a field element: the tag's ASCII bytes, big endian. */
export const DEVICE_KEY_TAG_FIELD = 0x7365736861742f7075702f6465766963652d6b65792f7631n;

/**
 * The hash of the authenticator's public key: `poseidon2(tag, canonical JWK, 0, 0)`, first lane.
 *
 * This is the value that joins the two halves of R-063. The device binding commits to it, and the PUP leaf
 * commits to it in its fourth lane, so the entropy and the device are one commitment rather than two
 * statements that happen to be presented together: a prover cannot prove absence for its entropy and answer
 * a challenge with somebody else's device, because the value in the credential and the value in the leaf have
 * to be the same one.
 *
 * It is computed from the JWK in canonical form, so two serialisations of one key hash the same, and it is
 * public wherever it is checked: it is a hash of a key the verifier is already holding.
 */
export function deviceKeyHash(publicKeyJwk: Record<string, unknown>): string {
  const canonical = new TextEncoder().encode(canonicalize(publicKeyJwk as never));
  return fieldToHex(poseidon2(DEVICE_KEY_TAG_FIELD, fieldOfBytes(canonical), 0n, 0n));
}

/** What a device binding states. */
export interface DeviceBindingClaims {
  /** The DID the device is bound to. */
  did: string;
  /** The authenticator's credential id and public key. */
  authenticator: AuthenticatorCredential;
  /**
   * The hash of the authenticator's public key, as `deviceKeyHash` computes it.
   *
   * Present so the credential states the same value the PUP leaf commits to. A verifier recomputes it from the
   * key in `authenticator` and refuses a credential that claims another one, so the field cannot be used to
   * present a device the credential does not hold.
   */
  device_key_hash: string;
  /** When the binding was made, RFC 3339. */
  iat: string;
}

export interface IssueDeviceBindingOptions {
  did: string;
  authenticator: AuthenticatorCredential;
  /** The DID's verification key: the binding is the agent's own statement about its device. */
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

const ALLOWED_KEYS = new Set(["Ed25519", "P-256"]);

function refuseBadAuthenticator(authenticator: AuthenticatorCredential): void {
  if (typeof authenticator.credential_id !== "string" || authenticator.credential_id.length < 16) {
    throw new PassportError(
      `a credential id is an opaque handle of at least 16 characters, got ${JSON.stringify(authenticator.credential_id)}`,
    );
  }
  const key = authenticator.public_key_jwk as { kty?: unknown; crv?: unknown };
  if (typeof key.kty !== "string") {
    throw new PassportError("the authenticator's public key is not a JWK: it has no kty");
  }
  const curve = typeof key.crv === "string" ? key.crv : key.kty === "OKP" ? null : undefined;
  if (key.kty === "OKP" && curve !== "Ed25519") {
    throw new PassportError(`this build accepts Ed25519 and P-256 authenticator keys, got OKP/${String(key.crv)}`);
  }
  if (key.kty === "EC" && curve !== "P-256") {
    throw new PassportError(`this build accepts Ed25519 and P-256 authenticator keys, got EC/${String(key.crv)}`);
  }
  if (key.kty !== "OKP" && key.kty !== "EC") {
    throw new PassportError(`this build accepts Ed25519 and P-256 authenticator keys, got ${key.kty}`);
  }
  void ALLOWED_KEYS;
}

/** Sign a device binding with the DID's verification key. */
export async function issueDeviceBinding(options: IssueDeviceBindingOptions): Promise<string> {
  if (options.signer.did !== options.did) {
    throw new PassportError(
      `a device binding is the DID's own statement about its device, and ${options.signer.did} is signing for ${options.did}`,
    );
  }
  refuseBadAuthenticator(options.authenticator);
  const claims: DeviceBindingClaims = {
    did: options.did,
    authenticator: options.authenticator,
    device_key_hash: deviceKeyHash(options.authenticator.public_key_jwk),
    iat: options.now.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: DEVICE_BINDING_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface VerifyDeviceBindingOptions {
  /** The DID the binding must be about. */
  did: string;
  /** The key for the DID's `kid`, resolved by the caller. Never fetched here. */
  resolveKey: (keyId: string) => Record<string, unknown> | null;
  /** The instant to judge `iat` against. */
  now: Date;
  /** Clock skew allowed on `iat`, in seconds. Defaults to 60. */
  clockSkewSeconds?: number;
}

export interface DeviceBindingVerdict {
  valid: boolean;
  claims: DeviceBindingClaims | null;
  errors: string[];
}

/** Check a binding: signed by the DID, about this DID, with an authenticator key this build accepts. */
export async function verifyDeviceBinding(jws: string, options: VerifyDeviceBindingOptions): Promise<DeviceBindingVerdict> {
  const parts = jws.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, errors: ["the binding is not a compact JWS"] };
  let header: { typ?: unknown; kid?: unknown };
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown; kid?: unknown };
  } catch {
    return { valid: false, claims: null, errors: ["the binding's header is not JSON"] };
  }
  if (header.typ !== DEVICE_BINDING_TYP) {
    return { valid: false, claims: null, errors: [`the header says ${JSON.stringify(header.typ)}, not ${DEVICE_BINDING_TYP}`] };
  }
  if (typeof header.kid !== "string") return { valid: false, claims: null, errors: ["the binding names no key"] };
  const key = options.resolveKey(header.kid);
  if (key === null) return { valid: false, claims: null, errors: [`no key is held for ${header.kid}`] };
  let payload: Uint8Array;
  try {
    ({ payload } = await compactVerify(jws, key as never, { algorithms: ["EdDSA"] }));
  } catch (error) {
    return { valid: false, claims: null, errors: [`the binding does not verify: ${(error as Error).message}`] };
  }
  const claims = JSON.parse(new TextDecoder().decode(payload)) as DeviceBindingClaims;
  const errors: string[] = [];
  if (claims.did !== options.did) {
    errors.push(`the binding is about ${claims.did}, and this passport is ${options.did}`);
  }
  try {
    refuseBadAuthenticator(claims.authenticator);
  } catch (error) {
    errors.push((error as Error).message);
  }
  // The credential's own claim about its device key has to be the hash of the key it carries: a binding that
  // stated one hash and held another key would be a device it does not have.
  const expected = deviceKeyHash(claims.authenticator.public_key_jwk ?? {});
  if (claims.device_key_hash !== expected) {
    errors.push(
      `the binding states device key ${JSON.stringify(claims.device_key_hash)}, and the key it carries hashes to ${expected}`,
    );
  }
  const iat = Date.parse(claims.iat);
  const skew = (options.clockSkewSeconds ?? 60) * 1000;
  if (Number.isNaN(iat)) errors.push(`the binding's instant ${JSON.stringify(claims.iat)} is not a date`);
  else if (iat > options.now.getTime() + skew) errors.push(`the binding is dated ${claims.iat}, later than ${options.now.toISOString()}`);
  return { valid: errors.length === 0, claims, errors };
}

/**
 * The assertion a device makes when a verifier challenges it.
 *
 * In a browser this is `navigator.credentials.get`, and the authenticator signs the challenge with the
 * private key that never leaves it. Here it is the same statement: the challenge, the DID and the
 * credential id, signed with the authenticator's key, so a test can hold the verifier to the shape a
 * real authenticator produces.
 */
export interface DeviceAssertionClaims {
  did: string;
  credential_id: string;
  challenge: string;
  iat: string;
}

export async function answerDeviceChallenge(options: {
  binding: DeviceBindingClaims;
  challenge: string;
  authenticatorKey: { keyId: string; privateKeyJwk: Record<string, unknown>; alg?: "EdDSA" | "ES256" };
  now: Date;
}): Promise<string> {
  if (typeof options.challenge !== "string" || options.challenge.length < 16) {
    throw new PassportError("a challenge has to be at least 16 characters: a short one is guessable");
  }
  const claims: DeviceAssertionClaims = {
    did: options.binding.did,
    credential_id: options.binding.authenticator.credential_id,
    challenge: options.challenge,
    iat: options.now.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: options.authenticatorKey.alg ?? "EdDSA", typ: DEVICE_ASSERTION_TYP, kid: options.authenticatorKey.keyId })
    .sign(options.authenticatorKey.privateKeyJwk);
}

export interface VerifyDeviceAssertionOptions {
  binding: DeviceBindingClaims;
  /** The challenge the verifier issued, which the assertion has to answer. */
  challenge: string;
  now: Date;
  clockSkewSeconds?: number;
}

/** Check that the device answered this challenge, for this DID, with this credential. */
export async function verifyDeviceAssertion(jws: string, options: VerifyDeviceAssertionOptions): Promise<DeviceBindingVerdict> {
  const parts = jws.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, errors: ["the assertion is not a compact JWS"] };
  const header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown; alg?: unknown };
  if (header.typ !== DEVICE_ASSERTION_TYP) {
    return { valid: false, claims: null, errors: [`the header says ${JSON.stringify(header.typ)}, not ${DEVICE_ASSERTION_TYP}`] };
  }
  let payload: Uint8Array;
  try {
    // The key is the authenticator's own, from the binding: a signature by the DID's key is exactly
    // what a copied credential would produce, so it is not accepted here.
    ({ payload } = await compactVerify(jws, options.binding.authenticator.public_key_jwk as never, {
      // A WebAuthn authenticator signs with EdDSA or ES256, and nothing else: the algorithm is pinned to the two
      // this codebase can produce, so a header cannot talk the verifier into a different one.
      algorithms: ["EdDSA", "ES256"],
    } as never));
  } catch (error) {
    return { valid: false, claims: null, errors: [`the assertion does not verify against the bound device's key: ${(error as Error).message}`] };
  }
  const claims = JSON.parse(new TextDecoder().decode(payload)) as DeviceAssertionClaims;
  const errors: string[] = [];
  if (claims.challenge !== options.challenge) errors.push("the assertion answers a different challenge");
  if (claims.did !== options.binding.did) errors.push(`the assertion is about ${claims.did}, and the binding is about ${options.binding.did}`);
  if (claims.credential_id !== options.binding.authenticator.credential_id) {
    errors.push("the assertion comes from a different credential than the one the binding names");
  }
  const iat = Date.parse(claims.iat);
  const skew = (options.clockSkewSeconds ?? 60) * 1000;
  if (Number.isNaN(iat)) errors.push(`the assertion's instant ${JSON.stringify(claims.iat)} is not a date`);
  else if (iat > options.now.getTime() + skew) errors.push(`the assertion is dated ${claims.iat}, later than ${options.now.toISOString()}`);
  return { valid: errors.length === 0, claims: claims as unknown as DeviceBindingClaims, errors };
}
