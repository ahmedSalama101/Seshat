// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * HTTP message signatures, RFC 9421 (R-069's transport half).
 *
 * A signed request is what makes the rest of the surface checkable by a party that is not in the middle of it: a
 * registry, an MCP server, an A2A peer or a decision point can tell that the message it received is the message the
 * agent signed, over whatever proxies and TLS terminations sit between them. The scheme this replaces signs a
 * canonicalised body in a header of this protocol's own invention, which means every peer needs this protocol's
 * code to check it; RFC 9421 is a standard header set that any implementation can verify.
 *
 * What is here is the part that has to be exactly right: the signature base (§2.5), the two header fields (§4.1,
 * §4.2), and Ed25519 (§3.3.6). The base is the whole difficulty - a byte out of place and a correct signature
 * fails - so `test/http-signature.test.ts` holds it against the RFC's own example (Appendix B.2.6) before anything
 * else is allowed to depend on it.
 *
 * Not here, and named rather than implied: `Accept-Signature` negotiation (§5), signature chains and the
 * `signature` parameter (§2.3), derived components such as `@query-param` (§2.2.8), and the RSA and HMAC algorithms.
 * A verifier that meets one of those refuses it by name instead of ignoring it.
 */

import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { createHash } from "node:crypto";

/** The components this implementation signs and verifies. Anything else is refused by name. */
const SUPPORTED_DERIVED = new Set(["@method", "@path", "@authority", "@query", "@target-uri"]);

export interface HttpSignatureParams {
  /** Seconds since the epoch, as `created`. */
  created: number;
  /** The key that signed, as `keyid`. */
  keyid: string;
  /** Seconds since the epoch, as `expires`. Optional. */
  expires?: number;
  /** An application tag, as `tag`. Optional. */
  tag?: string;
  /** A unique value for this signature, as `nonce`. Optional, and required of a state-changing request. */
  nonce?: string;
}

/** A request, as both the signer and the verifier see it. */
export interface HttpMessage {
  method: string;
  /** The absolute URL the request targets. */
  url: string;
  /** Header names lowercased. */
  headers: Record<string, string>;
  /** The body as sent, or null. */
  body?: Uint8Array | null;
}

/**
 * The value of a component, as §2.1 says to serialise it.
 *
 * A component this build does not cover throws: silently signing nothing where a caller asked for a field is how a
 * signature ends up covering less than its reader believes.
 */
function componentValue(name: string, message: HttpMessage): string {
  const url = new URL(message.url);
  if (name.startsWith("@")) {
    switch (name) {
      case "@method":
        return message.method.toUpperCase();
      case "@path":
        return url.pathname;
      case "@query":
        return url.search === "" ? "?" : url.search;
      case "@authority":
        return url.host.toLowerCase();
      case "@target-uri":
        return url.toString();
      default:
        throw new Error(`the component ${name} is not one this build covers`);
    }
  }
  const value = message.headers[name.toLowerCase()];
  if (value === undefined) throw new Error(`the message has no ${name} header to cover`);
  // §2.1: strip leading and trailing whitespace, and fold internal runs of whitespace to one space.
  return value.trim().replace(/[ \t]+/g, " ");
}

/** §2.5: the signature base, which is what is signed. */
export function signatureBase(components: string[], message: HttpMessage, params: HttpSignatureParams): string {
  const lines = components.map((name) => `"${name.toLowerCase()}": ${componentValue(name.toLowerCase(), message)}`);
  lines.push(`"@signature-params": ${signatureParameters(components, params)}`);
  return lines.join("\n");
}

/** The inner-list serialisation of the parameters, shared by the base and the `Signature-Input` field (§2.3). */
export function signatureParameters(components: string[], params: HttpSignatureParams): string {
  const list = components.map((name) => `"${name.toLowerCase()}"`).join(" ");
  let out = `(${list})`;
  out += `;created=${Math.floor(params.created)}`;
  if (params.expires !== undefined) out += `;expires=${Math.floor(params.expires)}`;
  if (params.nonce !== undefined) out += `;nonce="${params.nonce}"`;
  out += `;keyid="${params.keyid}"`;
  if (params.tag !== undefined) out += `;tag="${params.tag}"`;
  return out;
}

/** The `Content-Digest` value for a body (RFC 9530 §3), which is what a signature covers for a body. */
export function contentDigest(body: Uint8Array): string {
  return `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;
}

export interface SignOptions {
  /** The label: `sig1` unless a caller has a reason for another. */
  label?: string;
  /** The components to cover. A body implies `content-digest`, and it is added when it is not named. */
  components?: string[];
  created?: number;
  expires?: number;
  tag?: string;
  /** A value that is unique to this signature, so a replay of it can be refused. */
  nonce?: string;
}

/**
 * Sign a request, returning the headers to send with it.
 *
 * The covered set defaults to the method, the path, the authority and, when there is a body, its digest: the four
 * things that decide what the request does. A signature that covered only the body would let a signature be replayed
 * against another path, which is the failure this whole mechanism exists to prevent.
 */
export async function signHttpRequest(
  message: HttpMessage,
  key: { keyid: string; privateKeyJwk: Record<string, unknown> },
  options: SignOptions = {},
): Promise<Record<string, string>> {
  const label = options.label ?? "sig1";
  const hasBody = message.body !== undefined && message.body !== null && message.body.length > 0;
  const components = [...(options.components ?? ["@method", "@path", "@authority", ...(hasBody ? ["content-digest"] : [])])];
  const headers: Record<string, string> = { ...message.headers };
  if (hasBody) headers["content-digest"] = contentDigest(message.body as Uint8Array);
  const params: HttpSignatureParams = {
    created: options.created ?? Math.floor(Date.now() / 1000),
    keyid: key.keyid,
    ...(options.expires !== undefined ? { expires: options.expires } : {}),
    ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
    ...(options.tag !== undefined ? { tag: options.tag } : {}),
  };
  const base = signatureBase(components, { ...message, headers }, params);
  const privateKey = createPrivateKey({ key: key.privateKeyJwk as never, format: "jwk" });
  const signature = cryptoSign(null, Buffer.from(base, "utf8"), privateKey);
  headers["signature-input"] = `${label}=${signatureParameters(components, params)}`;
  headers["signature"] = `${label}=:${signature.toString("base64")}:`;
  return headers;
}

export interface HttpVerifyOptions {
  /**
   * The key for a `keyid`, or null when this verifier does not know it.
   *
   * `created` is the instant the signature claims, so a verifier whose keys change over time can
   * check the signature against the key that was current then rather than the one current now.
   */
  resolveKey: (keyid: string, created: number) => Record<string, unknown> | null;
  /** How far from now a `created` may be, in seconds. Defaults to 120. */
  maxAgeSeconds?: number;
  now?: number;
  /** The components this verifier insists on. A signature that covers fewer is refused. */
  required?: string[];
}

export interface HttpVerifyResult {
  valid: boolean;
  keyid: string | null;
  errors: string[];
  /** The instant the signature claims, in seconds since the epoch, when the field parsed. */
  created?: number;
  /** The nonce the signature carries, when it carries one. A state-changing request needs one. */
  nonce?: string | null;
  /** The instant the signature stops being usable, when it states one. */
  expires?: number;
  /** The application tag the signature carries, when it carries one. */
  tag?: string;
}

/** Parse one label out of a `Signature-Input`/`Signature` field, per the structured-field dictionary in §4. */
function dictionaryEntry(field: string | undefined, label: string): { params: string; value: string } | null {
  if (field === undefined) return null;
  for (const part of field.split(/,(?=\s*[A-Za-z0-9_-]+=)/)) {
    const text = part.trim();
    const eq = text.indexOf("=");
    if (eq === -1) continue;
    if (text.slice(0, eq).trim() !== label) continue;
    return { params: text.slice(eq + 1).trim(), value: text.slice(eq + 1).trim() };
  }
  return null;
}

/** The components and parameters out of a `Signature-Input` entry, which is an inner list plus parameters. */
function parseSignatureInput(entry: string): {
  components: string[];
  created: number;
  keyid: string;
  nonce: string | null;
  expires: number | null;
  tag: string | null;
} | null {
  const close = entry.indexOf(")");
  if (!entry.startsWith("(") || close === -1) return null;
  const components = [...entry.slice(1, close).matchAll(/"([^"]+)"/g)].map((match) => match[1] as string);
  const rest = entry.slice(close + 1);
  const created = /;created=(\d+)/.exec(rest)?.[1];
  const keyid = /;keyid="([^"]+)"/.exec(rest)?.[1];
  const nonce = /;nonce="([^"]+)"/.exec(rest)?.[1];
  // `expires` and `tag` are part of the signature base, so a verifier that dropped them rebuilt a
  // different base and refused every signature that used them - including the ones this build made
  // (review finding 6). They are read here and put back into the base, and `expires` is enforced.
  const expires = /;expires=(\d+)/.exec(rest)?.[1];
  const tag = /;tag="([^"]*)"/.exec(rest)?.[1];
  if (created === undefined || keyid === undefined) return null;
  return {
    components,
    created: Number(created),
    keyid,
    nonce: nonce ?? null,
    expires: expires === undefined ? null : Number(expires),
    tag: tag ?? null,
  };
}

/**
 * Verify a signed request.
 *
 * Every refusal names the reason: a missing field, a key this verifier does not know, a component the signature does
 * not cover but this verifier requires, a clock that is too far out, a digest that does not match the body, and a
 * signature that does not verify. A verifier that said only "invalid" would leave a peer unable to tell a bad
 * signature from a policy it did not meet.
 */
export async function verifyHttpRequest(message: HttpMessage, options: HttpVerifyOptions): Promise<HttpVerifyResult> {
  const errors: string[] = [];
  const label = "sig1";
  const input = dictionaryEntry(message.headers["signature-input"], label);
  const signatureField = dictionaryEntry(message.headers["signature"], label);
  if (input === null) return { valid: false, keyid: null, errors: ["the request carries no Signature-Input for sig1"] };
  if (signatureField === null) return { valid: false, keyid: null, errors: ["the request carries no Signature for sig1"] };

  const parsed = parseSignatureInput(input.params);
  if (parsed === null) return { valid: false, keyid: null, errors: ["the Signature-Input is not an inner list with created and keyid"] };
  for (const name of parsed.components) {
    if (name.startsWith("@") && !SUPPORTED_DERIVED.has(name)) {
      return { valid: false, keyid: parsed.keyid, errors: [`the signature covers ${name}, which this build does not implement`] };
    }
  }
  for (const name of options.required ?? []) {
    if (!parsed.components.includes(name)) errors.push(`the signature does not cover ${name}`);
  }

  const now = options.now ?? Math.floor(Date.now() / 1000);
  const maxAge = options.maxAgeSeconds ?? 120;
  if (Math.abs(now - parsed.created) > maxAge) {
    errors.push(`the signature is ${Math.abs(now - parsed.created)}s from this verifier's clock, beyond the ${maxAge}s window`);
  }

  // A body has to be covered by its digest, and the digest has to be the body's.
  const body = message.body ?? null;
  if (body !== null && body.length > 0) {
    if (!parsed.components.includes("content-digest")) {
      errors.push("the request has a body and the signature does not cover content-digest");
    } else {
      const expected = contentDigest(body);
      const presented = message.headers["content-digest"];
      if (presented !== expected) errors.push("the content-digest header does not match the body");
    }
  }

  const key = options.resolveKey(parsed.keyid, parsed.created);
  if (key === null) return { valid: false, keyid: parsed.keyid, errors: [...errors, `no key is held for ${parsed.keyid}`] };

  // The window `expires` states is the signer's own, and it is checked before the signature: a signature
  // that says when it stops being usable and is used after that is refused for that reason, not for a
  // digest that does not match.
  if (parsed.expires !== null) {
    if (parsed.expires <= parsed.created) {
      errors.push(`the signature expires at ${parsed.expires}, which is not after the ${parsed.created} it was created at`);
    } else if (now > parsed.expires) {
      errors.push(`the signature expired at ${parsed.expires}, and this verifier's clock is ${now}`);
    }
  }
  const params: HttpSignatureParams = {
    created: parsed.created,
    keyid: parsed.keyid,
    ...(parsed.nonce !== null ? { nonce: parsed.nonce } : {}),
    ...(parsed.expires !== null ? { expires: parsed.expires } : {}),
    ...(parsed.tag !== null ? { tag: parsed.tag } : {}),
  };
  const base = signatureBase(parsed.components, message, params);
  const raw = /^:(.*):$/.exec(signatureField.value)?.[1];
  if (raw === undefined) return { valid: false, keyid: parsed.keyid, errors: [...errors, "the Signature field is not a byte sequence"] };
  let verified = false;
  try {
    verified = cryptoVerify(null, Buffer.from(base, "utf8"), createPublicKey({ key: key as never, format: "jwk" }), Buffer.from(raw, "base64"));
  } catch (error) {
    return { valid: false, keyid: parsed.keyid, errors: [...errors, `the signature could not be checked: ${(error as Error).message}`] };
  }
  if (!verified) errors.push("the signature does not verify against the key for that keyid");
  return {
    valid: errors.length === 0,
    keyid: parsed.keyid,
    errors,
    created: parsed.created,
    nonce: parsed.nonce,
    ...(parsed.expires !== null ? { expires: parsed.expires } : {}),
    ...(parsed.tag !== null ? { tag: parsed.tag } : {}),
  };
}
