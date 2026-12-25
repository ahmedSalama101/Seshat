// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * DIDComm v2 between agents (R-054, KRS-006 §8.1).
 *
 * The papers name three interfaces for a registry: REST for applications, a verification API for fast
 * checks, and DIDComm v2 for agents. The first two are here; this is the third, as the message layer
 * an agent-to-agent exchange needs rather than as a second copy of the registry's routes.
 *
 * What is built, exactly:
 *
 *   - The message format: `id`, `type`, `from`, `to`, `created_time`, `body`, and the thread members
 *     (`thid`, `pthid`) that make a reply part of a conversation.
 *   - **Plaintext** packing, which is the format with no envelope.
 *   - **Anoncrypt**, the standard's anonymous envelope: an ECDH-ES key agreement per recipient, a
 *     content key wrapped with A256KW, and the message encrypted with A256GCM.
 *   - **Signed then anoncrypt**, which is how a sender is authenticated without ECDH-1PU: the message
 *     is a JWS signed by the sender's verification key, and the envelope hides it from everyone but
 *     the recipient. The DIDComm v2 specification names this as the way to get sender authentication
 *     where 1PU is not available.
 *
 * **Authcrypt with ECDH-1PU**, the standard's own authenticated envelope, is built: the derivation is
 * composed in this file because no JOSE library implements a DIDComm draft, and `packAuthcrypt` /
 * `unpack` are the two ends of it. A message layer that claims 1PU and does something else is worse
 * than one that says which mode it speaks, which is why the modes are listed here rather than assumed.
 *
 * In every mode that authenticates, the sender the signature proves and the `from` the body names are
 * the same DID. They are two statements, and the only thing that joins them is the DID the signing key
 * belongs to - so an envelope signed by one agent cannot claim to be from another (adversarial review F2).
 */

import { GeneralEncrypt, GeneralSign, generalDecrypt, generalVerify } from "jose";
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";

/** The media type a packed message carries, as DIDComm v2 names it. */
export const DIDCOMM_PLAINTEXT_TYPE = "application/didcomm-plain+json";
export const DIDCOMM_ENCRYPTED_TYPE = "application/didcomm-encrypted+json";
export const DIDCOMM_SIGNED_TYPE = "application/didcomm-signed+json";

/** A DIDComm v2 message, before it is packed. */
export interface DidcommMessage {
  /** `urn:uuid:...`, unique per message. A reply to the same message keeps this one and sets `thid`. */
  id: string;
  /** What the message is, as a URI: `https://didcomm.org/trust-ping/2.0/ping`. */
  type: string;
  from: string;
  to: string[];
  /** Seconds since the epoch, as DIDComm states times. */
  created_time: number;
  body: Record<string, unknown>;
  /** The thread this message belongs to. */
  thid?: string;
  /** The thread of the protocol this one is part of, when it is not the message thread. */
  pthid?: string;
}

/** What a recipient needs to read a message addressed to it. */
export interface RecipientKey {
  /** The key identifier a sender addresses: `<did>#<fragment>`. */
  kid: string;
  /** The recipient's X25519 public key, as a JWK. */
  publicKeyJwk: Record<string, unknown>;
}

export interface SenderKey {
  kid: string;
  /** The sender's Ed25519 private key, as a JWK: the message is signed, not key-agreed. */
  privateKeyJwk: Record<string, unknown>;
}

const DID_PATTERN = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/;

/** Why a message may not be packed or read, as a list. Empty means it may. */
export function validateMessage(message: unknown): string[] {
  const issues: string[] = [];
  if (message === null || typeof message !== "object" || Array.isArray(message)) return ["a message is an object"];
  const m = message as Record<string, unknown>;
  if (typeof m.id !== "string" || !/^urn:uuid:[0-9a-f-]{36}$/i.test(m.id)) issues.push("id must be a urn:uuid");
  if (typeof m.type !== "string" || !/^[a-z][a-z0-9+.-]*:\/\//i.test(m.type)) issues.push("type must be a URI");
  if (typeof m.from !== "string" || !DID_PATTERN.test(m.from)) issues.push("from must be a DID");
  if (!Array.isArray(m.to) || m.to.length === 0 || m.to.some((did) => typeof did !== "string" || !DID_PATTERN.test(did))) {
    issues.push("to must be a non-empty array of DIDs");
  }
  if (typeof m.created_time !== "number" || !Number.isFinite(m.created_time) || m.created_time <= 0) {
    issues.push("created_time must be a positive number of seconds");
  }
  if (m.body === null || typeof m.body !== "object" || Array.isArray(m.body)) issues.push("body must be an object");
  for (const member of ["thid", "pthid"] as const) {
    if (m[member] !== undefined && (typeof m[member] !== "string" || !/^urn:uuid:[0-9a-f-]{36}$/i.test(m[member] as string))) {
      issues.push(`${member} must be a urn:uuid when it is present`);
    }
  }
  return issues;
}

/** A fresh message id. */
export function newMessageId(): string {
  return `urn:uuid:${randomUUID()}`;
}

/** A message with the members DIDComm requires, from what the caller means to say. */
export function createMessage(input: {
  type: string;
  from: string;
  to: string[];
  body: Record<string, unknown>;
  now?: Date;
  thid?: string;
  pthid?: string;
}): DidcommMessage {
  const message: DidcommMessage = {
    id: newMessageId(),
    type: input.type,
    from: input.from,
    to: [...input.to],
    created_time: Math.floor((input.now ?? new Date()).getTime() / 1000),
    body: input.body,
    ...(input.thid !== undefined ? { thid: input.thid } : {}),
    ...(input.pthid !== undefined ? { pthid: input.pthid } : {}),
  };
  const issues = validateMessage(message);
  if (issues.length > 0) throw new Error(`didcomm: ${issues.join("; ")}`);
  return message;
}

/** Plaintext packing: the message, as JSON, with no envelope. */
export function packPlaintext(message: DidcommMessage): string {
  const issues = validateMessage(message);
  if (issues.length > 0) throw new Error(`didcomm: ${issues.join("; ")}`);
  return JSON.stringify(message);
}

/** Read a plaintext message, refusing one that is not a DIDComm message. */
export function unpackPlaintext(packed: string): DidcommMessage {
  let parsed: unknown;
  try {
    parsed = JSON.parse(packed);
  } catch {
    throw new Error("didcomm: a packed message is JSON");
  }
  const issues = validateMessage(parsed);
  if (issues.length > 0) throw new Error(`didcomm: ${issues.join("; ")}`);
  return parsed as DidcommMessage;
}

/** The signed form: a JWS over the message, which is what a recipient checks when it is unpacked. */
async function signMessage(message: DidcommMessage, sender: SenderKey): Promise<string> {
  const sign = new GeneralSign(new TextEncoder().encode(JSON.stringify(message)));
  sign.addSignature(sender.privateKeyJwk).setProtectedHeader({ alg: "EdDSA", typ: "JWM", kid: sender.kid });
  return JSON.stringify(await sign.sign());
}

/**
 * Anoncrypt: the standard's anonymous envelope.
 *
 * The sender's identity is inside the message and nowhere in the envelope, which is what "anonymous"
 * means here: anyone holding the recipient's key can read it, and the recipient learns who claims to
 * have sent it from the `from` member and nothing else. When the claim has to be checkable, the
 * message is signed first and the envelope carries the signature.
 */
export async function packAnoncrypt(message: DidcommMessage, recipients: readonly RecipientKey[]): Promise<string> {
  const issues = validateMessage(message);
  if (issues.length > 0) throw new Error(`didcomm: ${issues.join("; ")}`);
  if (recipients.length === 0) throw new Error("didcomm: an encrypted message needs at least one recipient");
  const envelope = new GeneralEncrypt(new TextEncoder().encode(JSON.stringify(message)));
  envelope.setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM", typ: DIDCOMM_ENCRYPTED_TYPE });
  for (const recipient of recipients) {
    envelope.addRecipient(recipient.publicKeyJwk).setUnprotectedHeader({ kid: recipient.kid });
  }
  const jwe = await envelope.encrypt();
  return JSON.stringify(jwe);
}

/**
 * Signed then anoncrypt: the sender's key signs the message, and the envelope hides it from everyone
 * but the recipients. This is the authenticated path this build has; ECDH-1PU authcrypt is not it.
 */
export async function packSignedAnoncrypt(
  message: DidcommMessage,
  sender: SenderKey,
  recipients: readonly RecipientKey[],
): Promise<string> {
  const signed = await signMessage(message, sender);
  const issues = validateMessage(message);
  if (issues.length > 0) throw new Error(`didcomm: ${issues.join("; ")}`);
  if (recipients.length === 0) throw new Error("didcomm: an encrypted message needs at least one recipient");
  const envelope = new GeneralEncrypt(new TextEncoder().encode(signed));
  envelope.setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM", typ: DIDCOMM_SIGNED_TYPE });
  for (const recipient of recipients) {
    envelope.addRecipient(recipient.publicKeyJwk).setUnprotectedHeader({ kid: recipient.kid });
  }
  const jwe = await envelope.encrypt();
  return JSON.stringify(jwe);
}

/** The DID a key identifier belongs to: `did:seshat:...#verification-1` is `did:seshat:...`. */
function didOfKid(kid: string): string {
  const hash = kid.indexOf("#");
  return hash === -1 ? kid : kid.slice(0, hash);
}

/**
 * A signature authenticates the sender only when the key that made it is the sender's.
 *
 * Without this, `authenticated: true` meant "somebody with a key the recipient trusts signed these bytes", and
 * the body was free to name anybody as `from`: a message signed by one agent could claim to come from another,
 * and the recipient would pass it on as authenticated. The signature and the `from` are two statements, and the
 * only thing that joins them is the DID the signing key belongs to.
 */
function assertSignerIsSender(message: DidcommMessage, kid: string): void {
  const signer = didOfKid(kid);
  const from = typeof message.from === "string" ? message.from : "";
  if (from === "") {
    throw new Error("didcomm: a signed message that names no sender cannot be authenticated: the signature says which key signed it, and nothing says whose message it is");
  }
  if (signer !== from) {
    throw new Error(
      `didcomm: the envelope is signed by ${signer} and the message is from ${from}: a signature by another key authenticates another sender, whatever the body says`,
    );
  }
}

export interface UnpackedMessage {
  message: DidcommMessage;
  /** Whether the sender proved itself: true for a signed message, false for an anonymous one. */
  authenticated: boolean;
  /** The key that signed it, when it was signed. */
  signerKid: string | null;
}

/**
 * Read an envelope addressed to this recipient.
 *
 * The envelope is opened with the recipient's own key, and then the message inside is read: a signed
 * one is verified against the key the caller supplies for the signer it names, and an unsigned one is
 * returned with `authenticated: false` so a caller can tell the two apart instead of assuming.
 */
export async function unpack(
  packed: string,
  options: {
    recipientKeyJwk: Record<string, unknown>;
    /** The key identifier this recipient answers to, when the envelope has several recipients. */
    recipientKid?: string;
    /** The signer's public key, by kid. A signature from a kid with no key here fails. */
    senderKeys?: Record<string, Record<string, unknown>>;
    /**
     * Where to find a signer's key when it is not in `senderKeys`. A recipient that keeps its own
     * record of who holds which key - a registry, a directory - answers from there rather than being
     * handed a map it cannot build before it has read the message.
     */
    resolveSenderKey?: (kid: string) => Record<string, unknown> | null | Promise<Record<string, unknown> | null>;
  },
): Promise<UnpackedMessage> {
  let jwe: Record<string, unknown>;
  try {
    jwe = JSON.parse(packed) as Record<string, unknown>;
  } catch {
    throw new Error("didcomm: a packed message is JSON");
  }
  // An authcrypt envelope is not a JOSE envelope this build can hand to a JOSE library: 1PU is a
  // DIDComm draft, so the derivation is composed in this file. The type in the protected header is
  // what decides, and an envelope this build cannot read is refused with that type named.
  const protectedHeader = (() => {
    const raw = jwe.protected;
    if (typeof raw !== "string") return {} as Record<string, unknown>;
    try {
      return JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as Record<string, unknown>;
    } catch {
      return {} as Record<string, unknown>;
    }
  })();
  if (protectedHeader.alg === DIDCOMM_AUTHCRYPT_ALG) {
    const resolver = options.resolveSenderKey;
    if (resolver === undefined) throw new Error("didcomm: an ECDH-1PU envelope needs the sender's key, and no resolver was given");
    const plaintext = await openAuthcrypt(jwe, {
      recipientKeyJwk: options.recipientKeyJwk,
      ...(options.recipientKid !== undefined ? { recipientKid: options.recipientKid } : {}),
      resolveSenderKey: resolver,
    });
    const opened = unpackPlaintext(new TextDecoder().decode(plaintext));
    const signerKid = String(protectedHeader.skid ?? "");
    assertSignerIsSender(opened, signerKid);
    return { message: opened, authenticated: true, signerKid };
  }
  if (typeof protectedHeader.alg === "string" && protectedHeader.alg !== "ECDH-ES+A256KW") {
    throw new Error(`didcomm: ${protectedHeader.alg} is an envelope algorithm this build does not read (it reads ECDH-ES+A256KW and ${DIDCOMM_AUTHCRYPT_ALG})`);
  }
  const decrypted = await generalDecrypt(jwe as unknown as Parameters<typeof generalDecrypt>[0], options.recipientKeyJwk);
  const plaintext = new TextDecoder().decode(decrypted.plaintext);
  const typ = (decrypted.protectedHeader ?? {}).typ;
  if (typ === DIDCOMM_ENCRYPTED_TYPE) {
    return { message: unpackPlaintext(plaintext), authenticated: false, signerKid: null };
  }
  if (typ !== DIDCOMM_SIGNED_TYPE) {
    throw new Error(`didcomm: ${String(typ)} is not an envelope this build reads`);
  }
  const signed = JSON.parse(plaintext) as { payload: string; signatures: { protected: string }[] };
  const header = JSON.parse(Buffer.from(signed.signatures[0]?.protected ?? "", "base64url").toString("utf8")) as { kid?: unknown };
  const kid = typeof header.kid === "string" ? header.kid : null;
  if (kid === null) throw new Error("didcomm: a signed message names no key");
  const senderKey =
    options.senderKeys?.[kid] ?? (options.resolveSenderKey === undefined ? undefined : await options.resolveSenderKey(kid));
  if (senderKey === undefined || senderKey === null) throw new Error(`didcomm: no key for ${kid}, so the sender cannot be checked`);
  await generalVerify(signed as unknown as Parameters<typeof generalVerify>[0], senderKey);
  const message = unpackPlaintext(Buffer.from(signed.payload, "base64url").toString("utf8"));
  assertSignerIsSender(message, kid);
  return { message, authenticated: true, signerKid: kid };
}

// ---------------------------------------------------------------------------------------------
// ECDH-1PU authcrypt
// ---------------------------------------------------------------------------------------------
//
// The standard's authenticated envelope, composed here because no JOSE library implements 1PU: it is
// a DIDComm draft, not a JOSE one. The primitives are audited and none of them is ours:
//
//   - X25519 from @noble/curves (`x25519.getSharedSecret`, `x25519.getPublicKey`) for both the
//     static-ephemeral and the static-static steps.
//   - AES-256 key wrap (`id-aes256-wrap`) and AES-256-GCM (`aes-256-gcm`) from node's OpenSSL binding.
//   - SHA-256 for the Concat KDF, also from node.
//
// What this file writes itself is the composition the specification defines, and nothing else: the
// two shared secrets concatenated, the Concat KDF with the spec's OtherInfo, the key unwrap and the
// AEAD. The test for it is a second, independent implementation of the same steps in `test/`.

/** The envelope type this module writes for an authenticated envelope. */
export const DIDCOMM_AUTHCRYPT_ALG = "ECDH-1PU+A256KW";

function uint32(value: number): Buffer {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value, 0);
  return buffer;
}

/** The length-prefixed member the Concat KDF's OtherInfo uses (NIST SP 800-56A, 5.8.1). */
function lengthPrefixed(value: Buffer): Buffer {
  return Buffer.concat([uint32(value.length), value]);
}

/**
 * The Concat KDF, one SHA-256 round per 32 bytes of key.
 *
 * `algorithmId` is the JWE `alg`, `partyUInfo` and `partyVInfo` are the base64url values the envelope
 * carries in `apu` and `apv`, and `keyBits` is what the key management algorithm needs: 256 for a
 * key-wrapping KEK. The counter starts at one and each round hashes `counter || Z || OtherInfo`, exactly
 * as the NIST function does with SHA-256.
 *
 * The two party values are decoded before they are length-prefixed. NIST SP 800-56A's OtherInfo carries
 * PartyUInfo and PartyVInfo as octet strings, and the base64url in the header is the JOSE encoding of
 * those octets - so the string the header shows is not the string the KDF consumes. Encoding the base64url
 * text instead changes the KEK for every envelope, consistently on both ends of this build and never
 * against a peer that follows the spec (adversarial review F3).
 */
export function concatKdf(options: {
  sharedSecret: Uint8Array;
  algorithmId: string;
  partyUInfo: string;
  partyVInfo: string;
  keyBits: number;
}): Buffer {
  const otherInfo = Buffer.concat([
    lengthPrefixed(Buffer.from(options.algorithmId, "utf8")),
    lengthPrefixed(Buffer.from(options.partyUInfo, "base64url")),
    lengthPrefixed(Buffer.from(options.partyVInfo, "base64url")),
    uint32(options.keyBits),
  ]);
  const chunks: Buffer[] = [];
  let produced = 0;
  for (let counter = 1; produced < options.keyBits / 8; counter += 1) {
    const digest = createHash("sha256")
      .update(uint32(counter))
      .update(Buffer.from(options.sharedSecret))
      .update(otherInfo)
      .digest();
    chunks.push(digest);
    produced += digest.length;
  }
  return Buffer.concat(chunks).subarray(0, options.keyBits / 8);
}

function x25519Private(jwk: Record<string, unknown>): Uint8Array {
  if (typeof jwk.d !== "string") throw new Error("didcomm: an X25519 private key is a JWK with d");
  return new Uint8Array(Buffer.from(jwk.d, "base64url"));
}

function x25519Public(jwk: Record<string, unknown>): Uint8Array {
  if (typeof jwk.x !== "string") throw new Error("didcomm: an X25519 public key is a JWK with x");
  return new Uint8Array(Buffer.from(jwk.x, "base64url"));
}

function aesKeyWrap(kek: Buffer, cek: Buffer): Buffer {
  const cipher = createCipheriv("id-aes256-wrap", kek, Buffer.alloc(8, 0xa6));
  return Buffer.concat([cipher.update(cek), cipher.final()]);
}

function aesKeyUnwrap(kek: Buffer, wrapped: Buffer): Buffer {
  const decipher = createDecipheriv("id-aes256-wrap", kek, Buffer.alloc(8, 0xa6));
  return Buffer.concat([decipher.update(wrapped), decipher.final()]);
}

/** A sender's key material for an authenticated envelope: it must sign nothing, it agrees. */
export interface AuthcryptSenderKey {
  /** The key identifier the recipient resolves: `<did>#<fragment>`. */
  kid: string;
  /** The sender's X25519 private key, as a JWK. */
  privateKeyJwk: Record<string, unknown>;
}

/**
 * Pack a message with ECDH-1PU authcrypt: the sender's own key and an ephemeral key are both used, so
 * the recipient's key unwraps the content key only if the envelope was made by the holder of the
 * sender's key, and the sender cannot be swapped afterwards.
 */
export async function packAuthcrypt(
  message: DidcommMessage,
  sender: AuthcryptSenderKey,
  recipients: readonly RecipientKey[],
  /**
   * The randomness to use instead of fresh randomness. Only for tests and frozen vectors: an
   * envelope whose ephemeral key is chosen by the caller is not a fresh envelope, and using this in a
   * deployment would reuse a key pair across messages.
   */
  fixed?: { ephemeralPrivate?: Uint8Array; cek?: Uint8Array; iv?: Uint8Array },
): Promise<string> {
  const issues = validateMessage(message);
  if (issues.length > 0) throw new Error(`didcomm: ${issues.join("; ")}`);
  if (recipients.length === 0) throw new Error("didcomm: an encrypted message needs at least one recipient");
  const senderPrivate = x25519Private(sender.privateKeyJwk);
  const ephemeralPrivate = fixed?.ephemeralPrivate === undefined ? randomBytes(32) : Buffer.from(fixed.ephemeralPrivate);
  const ephemeralPublic = x25519.getPublicKey(ephemeralPrivate);
  const cek = fixed?.cek === undefined ? randomBytes(32) : Buffer.from(fixed.cek);
  const apu = Buffer.from(sender.kid, "utf8").toString("base64url");
  const protectedHeader = {
    alg: DIDCOMM_AUTHCRYPT_ALG,
    enc: "A256GCM",
    typ: DIDCOMM_ENCRYPTED_TYPE,
    skid: sender.kid,
    apu,
  };
  const protectedB64 = Buffer.from(JSON.stringify(protectedHeader), "utf8").toString("base64url");
  const recipientsOut: { header: Record<string, unknown>; encrypted_key: string }[] = [];
  for (const recipient of recipients) {
    const recipientPublic = x25519Public(recipient.publicKeyJwk);
    const ze = x25519.getSharedSecret(ephemeralPrivate, recipientPublic);
    const zs = x25519.getSharedSecret(senderPrivate, recipientPublic);
    const kek = concatKdf({
      sharedSecret: Buffer.concat([Buffer.from(ze), Buffer.from(zs)]),
      algorithmId: DIDCOMM_AUTHCRYPT_ALG,
      partyUInfo: apu,
      partyVInfo: Buffer.from(recipient.kid, "utf8").toString("base64url"),
      keyBits: 256,
    });
    recipientsOut.push({
      header: {
        kid: recipient.kid,
        epk: { kty: "OKP", crv: "X25519", x: Buffer.from(ephemeralPublic).toString("base64url") },
      },
      encrypted_key: aesKeyWrap(kek, cek).toString("base64url"),
    });
  }
  const iv = fixed?.iv === undefined ? randomBytes(12) : Buffer.from(fixed.iv);
  const cipher = createCipheriv("aes-256-gcm", cek, iv);
  cipher.setAAD(Buffer.from(protectedB64, "ascii"));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(message), "utf8")), cipher.final()]);
  const jwe = {
    protected: protectedB64,
    recipients: recipientsOut,
    iv: iv.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url"),
  };
  return JSON.stringify(jwe);
}

/**
 * Open an ECDH-1PU envelope addressed to this recipient.
 *
 * The sender's static key comes from the caller's own record of it, looked up by the `skid` the
 * envelope names: the whole point of 1PU is that the sender's key took part in the derivation, so a
 * key that arrived with the envelope would prove nothing.
 */
export async function openAuthcrypt(
  jwe: Record<string, unknown>,
  options: {
    recipientKeyJwk: Record<string, unknown>;
    recipientKid?: string;
    resolveSenderKey: (kid: string) => Record<string, unknown> | null | Promise<Record<string, unknown> | null>;
  },
): Promise<Uint8Array> {
  const protectedB64 = jwe.protected;
  if (typeof protectedB64 !== "string") throw new Error("didcomm: an authcrypt envelope has a protected header");
  const header = JSON.parse(Buffer.from(protectedB64, "base64url").toString("utf8")) as {
    alg?: unknown;
    skid?: unknown;
    apu?: unknown;
  };
  if (header.alg !== DIDCOMM_AUTHCRYPT_ALG) throw new Error(`didcomm: ${String(header.alg)} is not an authcrypt algorithm`);
  const skid = typeof header.skid === "string" ? header.skid : null;
  if (skid === null) throw new Error("didcomm: an authcrypt envelope names the sender's key (skid)");
  const senderPublic = await options.resolveSenderKey(skid);
  if (senderPublic === null || senderPublic === undefined) {
    throw new Error(`didcomm: no key for ${skid}, so an ECDH-1PU envelope cannot be opened`);
  }
  const recipients = Array.isArray(jwe.recipients) ? (jwe.recipients as Record<string, unknown>[]) : [];
  const mine = recipients.find((entry) => {
    const recipientHeader = (entry.header ?? {}) as Record<string, unknown>;
    return options.recipientKid === undefined || recipientHeader.kid === options.recipientKid;
  });
  if (mine === undefined) throw new Error("didcomm: this envelope has no recipient this key can open");
  const recipientHeader = (mine.header ?? {}) as Record<string, unknown>;
  const epk = recipientHeader.epk as Record<string, unknown> | undefined;
  if (epk === undefined) throw new Error("didcomm: an authcrypt envelope carries the sender's ephemeral key (epk)");
  const recipientPrivate = x25519Private(options.recipientKeyJwk);
  const ze = x25519.getSharedSecret(recipientPrivate, x25519Public(epk));
  const zs = x25519.getSharedSecret(recipientPrivate, x25519Public(senderPublic));
  const apu = typeof header.apu === "string" ? header.apu : Buffer.from(skid, "utf8").toString("base64url");
  const apv = Buffer.from(String(recipientHeader.kid ?? options.recipientKid ?? ""), "utf8").toString("base64url");
  const kek = concatKdf({
    sharedSecret: Buffer.concat([Buffer.from(ze), Buffer.from(zs)]),
    algorithmId: DIDCOMM_AUTHCRYPT_ALG,
    partyUInfo: apu,
    partyVInfo: apv,
    keyBits: 256,
  });
  const wrapped = Buffer.from(String(mine.encrypted_key ?? ""), "base64url");
  const cek = aesKeyUnwrap(kek, wrapped);
  const iv = Buffer.from(String(jwe.iv ?? ""), "base64url");
  const tag = Buffer.from(String(jwe.tag ?? ""), "base64url");
  const decipher = createDecipheriv("aes-256-gcm", cek, iv);
  decipher.setAAD(Buffer.from(protectedB64, "ascii"));
  decipher.setAuthTag(tag);
  return new Uint8Array(Buffer.concat([decipher.update(Buffer.from(String(jwe.ciphertext ?? ""), "base64url")), decipher.final()]));
}
