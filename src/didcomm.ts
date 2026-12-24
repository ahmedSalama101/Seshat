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
 * What is not built: **authcrypt with ECDH-1PU**, the standard's own authenticated envelope. A peer
 * that sends 1PU cannot be read here, and a peer that expects it cannot read these. That is stated in
 * SPEC §12.54 rather than papered over, because a message layer that claims 1PU and does something
 * else is worse than one that says which mode it speaks.
 */

import { GeneralEncrypt, GeneralSign, generalDecrypt, generalVerify } from "jose";
import { randomUUID } from "node:crypto";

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
  return { message, authenticated: true, signerKid: kid };
}
