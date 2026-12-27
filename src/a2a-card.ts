// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A signed A2A Agent Card.
 *
 * A2A is how one agent finds another and what it can do. The card is the whole of the discovery
 * story: it is fetched from `/.well-known/agent-card.json` on a domain, and a client believes what it
 * says - this agent's name, its endpoint, its skills, and the schemes it wants for a call. Nothing in
 * that story says who wrote the card. A client that fetches it over TLS knows which host served it,
 * which is a different fact from which agent is described.
 *
 * The specification has a place for that: `A2aAgentCard.signatures`, a list of JWS signatures over the
 * card. So a card can be signed by the DID it describes, with the same key the DID document names,
 * and a reader that already resolves DIDs can check it: the card says which agent this is, and the
 * key that signed it is the one the DID itself published.
 *
 * The fields are the specification's (A2A 1.0.0, `specification/a2a.proto`), and only the ones this
 * build writes and reads are typed here. A field this build does not know about is preserved: a card
 * is signed over what it actually says, so dropping an unknown field would be changing the document
 * before checking it.
 */

import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { canonicalize } from "./canonical.js";
import { parseKeyId } from "./didseshat.js";

/** Where a client looks for the card (A2A, "Agent Discovery", well-known URI). */
export const AGENT_CARD_PATH = "/.well-known/agent-card.json";

export interface A2aInterface {
  url: string;
  /** `JSONRPC`, `GRPC` or `HTTP+JSON`; the specification leaves this open. */
  protocol_binding: string;
  protocol_version: string;
  tenant?: string;
}

export interface A2aSkill {
  id: string;
  name: string;
  description: string;
  tags: string[];
  examples?: string[];
  input_modes?: string[];
  output_modes?: string[];
}

export interface A2aCapabilities {
  streaming?: boolean;
  push_notifications?: boolean;
  extended_agent_card?: boolean;
}

export interface A2aProvider {
  organization?: string;
  url?: string;
}

/** The JWS over a card, split into the fields the specification gives it. */
export interface A2aCardSignature {
  /** base64url of the protected header JSON. */
  protected: string;
  /** base64url of the signature bytes. */
  signature: string;
  header?: Record<string, unknown>;
}

export interface A2aAgentCard {
  name: string;
  description: string;
  supported_interfaces: A2aInterface[];
  version: string;
  capabilities: A2aCapabilities;
  default_input_modes: string[];
  default_output_modes: string[];
  skills: A2aSkill[];
  provider?: A2aProvider;
  documentation_url?: string;
  icon_url?: string;
  signatures?: A2aCardSignature[];
  [field: string]: unknown;
}

/**
 * The bytes a signature covers: the card without its own signatures, in RFC 8785 canonical form.
 *
 * A card cannot sign itself, so `signatures` is excluded rather than emptied - an empty array is a
 * value, and signing a card that carries `"signatures": []` would make adding a second signature a
 * change to the signed content.
 */
export function a2aCardPayload(card: A2aAgentCard): string {
  const { signatures: _ignored, ...rest } = card;
  return canonicalize(rest);
}

export interface SignA2aCardOptions {
  /** The DID that owns the key and that the card describes. */
  signerDid: string;
  /** The verification key fragment, without the DID. */
  fragment: string;
  privateKeyJwk: Record<string, unknown>;
  /** Adds to a card that already carries signatures rather than replacing them. */
  replace?: boolean;
}

function b64url(bytes: Buffer | string): string {
  return Buffer.from(bytes).toString("base64url");
}

/**
 * Sign a card with the DID's verification key, returning a new card.
 *
 * The protected header carries `alg: EdDSA` and `kid: <did>#<fragment>`, so a reader learns both what
 * to check and which key to check it with without being told out of band.
 */
export function signA2aCard(card: A2aAgentCard, options: SignA2aCardOptions): A2aAgentCard {
  const protectedHeader = { alg: "EdDSA", kid: `${options.signerDid}#${options.fragment}` };
  const protectedField = b64url(JSON.stringify(protectedHeader));
  const payload = b64url(a2aCardPayload(card));
  const signingInput = `${protectedField}.${payload}`;
  const key = createPrivateKey({ key: options.privateKeyJwk as never, format: "jwk" });
  const signature = cryptoSign(null, Buffer.from(signingInput, "utf8"), key);
  const entry: A2aCardSignature = { protected: protectedField, signature: b64url(signature) };
  const existing = options.replace === true ? [] : (card.signatures ?? []);
  return { ...card, signatures: [...existing, entry] };
}

export interface VerifyA2aCardOptions {
  /** The key for a `kid`, or null when this verifier does not know it. */
  resolveKey: (keyid: string) => Record<string, unknown> | null;
  /** How many signatures have to verify. Defaults to one. */
  required?: number;
  /**
   * The DID this card has to belong to.
   *
   * A card names no DID of its own: the only thing that says whose it is is the key that signed it, so a
   * check that does not say who it expected is a check that any DID can pass. Required for a verdict to
   * be valid, and optional in the type so a caller can ask the question and get a named refusal.
   */
  expectedDid?: string;
}

export interface A2aCardVerdict {
  valid: boolean;
  /** The DIDs whose signatures verified, in the card's order. */
  signers: string[];
  errors: string[];
}

/**
 * Check a card's signatures.
 *
 * Every refusal names the reason. A card with no signature is refused rather than accepted quietly:
 * a caller that asked for a signed card and got an unsigned one has learned something it must not
 * mistake for a pass.
 */
export function verifyA2aCard(card: A2aAgentCard, options: VerifyA2aCardOptions): A2aCardVerdict {
  const errors: string[] = [];
  const signers: string[] = [];
  const signatures = card.signatures ?? [];
  const required = options.required ?? 1;
  if (signatures.length === 0) {
    return { valid: false, signers, errors: ["the card carries no signature"] };
  }
  const payload = b64url(a2aCardPayload(card));
  for (const entry of signatures) {
    let header: { alg?: unknown; kid?: unknown };
    try {
      header = JSON.parse(Buffer.from(entry.protected, "base64url").toString("utf8")) as { alg?: unknown; kid?: unknown };
    } catch {
      errors.push("a signature's protected header is not JSON");
      continue;
    }
    if (header.alg !== "EdDSA") {
      errors.push(`a signature is ${JSON.stringify(header.alg)} rather than EdDSA`);
      continue;
    }
    if (typeof header.kid !== "string") {
      errors.push("a signature names no key");
      continue;
    }
    let did: string;
    try {
      did = parseKeyId(header.kid).did;
    } catch (error) {
      errors.push(`a signature names ${header.kid}, which is not a DID key: ${(error as Error).message}`);
      continue;
    }
    const key = options.resolveKey(header.kid);
    if (key === null) {
      errors.push(`no key is held for ${header.kid}`);
      continue;
    }
    let verified = false;
    try {
      verified = cryptoVerify(
        null,
        Buffer.from(`${entry.protected}.${payload}`, "utf8"),
        createPublicKey({ key: key as never, format: "jwk" }),
        Buffer.from(entry.signature, "base64url"),
      );
    } catch (error) {
      errors.push(`the signature could not be checked: ${(error as Error).message}`);
      continue;
    }
    if (!verified) {
      errors.push(`the signature by ${header.kid} does not verify over this card`);
      continue;
    }
    if (!signers.includes(did)) signers.push(did);
  }
  if (signers.length < required) {
    errors.push(`${signers.length} signature(s) verified and this check needs ${required}`);
  }
  if (options.expectedDid === undefined) {
    errors.push("the card was checked without the DID it has to belong to, so a signature by any DID passes");
  } else if (!signers.includes(options.expectedDid)) {
    const who = signers.length === 0 ? "no DID's signature verified" : `it is signed by ${signers.join(", ")}`;
    errors.push(`the card has to belong to ${options.expectedDid}, and ${who}`);
  }
  return { valid: errors.length === 0 && signers.length >= required && options.expectedDid !== undefined && signers.includes(options.expectedDid), signers, errors };
}
