// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `did:web` as a resolution source (SPEC §12.22, R-051).
 *
 * R-051 asks the resolver to support `did:web` beside this protocol's own method. The reason is not
 * fashion: a partner that already publishes a DID document on its own domain should not have to mint a
 * second identifier to be readable, and a verifier that can only resolve one method is a verifier that
 * only works inside one network.
 *
 * The mapping is the method's own, and it is the whole of the trust model: `did:web:example.com` is
 * `https://example.com/.well-known/did.json`, and `did:web:example.com:user:alice` is
 * `https://example.com/user/alice/did.json`. Whatever answers at that URL speaks for that name, which is
 * why this module is strict about the three things that would let a name point somewhere else:
 *
 *   - **HTTPS only.** A `did:web` over cleartext is a name anyone on the path can answer for.
 *   - **The URL is built from the identifier, never from the document.** No redirects are followed to
 *     another origin, and a document whose `id` is not the DID asked for is refused: a document for
 *     another DID is an answer to a question nobody asked.
 *   - **The identifier is checked before it becomes a URL.** Only the method's own alphabet, no query,
 *     no fragment, no `..` segment, no scheme in the method-specific part - a DID that could address
 *     another host or another path is refused rather than fetched.
 *
 * **What this does not do.** It does not make a `did:web` a Seshat passport. A passport's subject and
 * its layer issuers are `did:seshat` (§3), and widening that is a decision about identity, not about
 * resolution: a `did:web` is only as trustworthy as the domain that serves it, and this protocol's
 * offline story rests on identifiers that are self-certifying. So this module makes a partner's
 * `did:web` resolvable, and the spec says plainly that a passport under it is not yet a thing.
 */

import { httpRequest } from "./http.js";
import type { DidSource } from "./didresolver.js";

/** The method name this module resolves. */
export const DID_WEB = "did:web";

/** The alphabet a `did:web` method-specific part may use, before percent-decoding. */
const METHOD_SPECIFIC = /^[A-Za-z0-9._%:-]+$/;

/** Whether a string is a `did:web` identifier at all. */
export function isDidWeb(value: unknown): value is string {
  if (typeof value !== "string" || !value.startsWith(`${DID_WEB}:`)) return false;
  const rest = value.slice(DID_WEB.length + 1);
  if (rest.length === 0 || !METHOD_SPECIFIC.test(rest)) return false;
  // A method-specific part that carries a scheme, a query or a fragment is addressing something else.
  if (/[?#/]/.test(rest)) return false;
  const segments = rest.split(":");
  return segments.every((segment) => segment.length > 0 && segment !== "." && segment !== "..");
}

/**
 * The URL a `did:web` resolves at.
 *
 * The first segment is the host (percent-decoded, which is how the method spells a port); the rest are
 * path segments. Anything that is not a `did:web` this module accepts throws rather than producing a
 * URL, because a wrong URL here is a request to the wrong server.
 */
export function didWebToUrl(did: string): string {
  if (!isDidWeb(did)) throw new Error(`${JSON.stringify(did)} is not a did:web this resolver will fetch`);
  const segments = did.slice(DID_WEB.length + 1).split(":");
  const host = decodeURIComponent(segments[0] as string).toLowerCase();
  if (!/^[a-z0-9.-]+(?::\d+)?$/.test(host)) throw new Error(`the did:web host ${JSON.stringify(host)} is not a host name`);
  const path = segments.slice(1).map((segment) => encodeURIComponent(decodeURIComponent(segment)));
  return path.length === 0
    ? `https://${host}/.well-known/did.json`
    : `https://${host}/${path.join("/")}/did.json`;
}

export interface DidWebSourceOptions {
  /** Called with each request, so a caller can count what a resolution cost. */
  onRequest?: () => void;
  /** Refuse documents larger than this, so an answer cannot be a denial of service. */
  maxBytes?: number;
  timeoutMs?: number;
}

/** A DID source backed by `did:web`'s HTTPS mapping. */
export class DidWebSource implements DidSource {
  readonly name = "did:web";

  constructor(private readonly options: DidWebSourceOptions = {}) {}

  async get(did: string): Promise<unknown | null> {
    if (!isDidWeb(did)) return null;
    const url = didWebToUrl(did);
    this.options.onRequest?.();
    const response = await httpRequest(url, {
      accept: "application/did+json, application/json",
      ...(this.options.timeoutMs !== undefined ? { timeoutMs: this.options.timeoutMs } : {}),
    });
    if (response.status === 404) return null;
    if (response.status !== 200) throw new Error(`did:web ${did} answered ${response.status}`);
    const limit = this.options.maxBytes ?? 256 * 1024;
    if (typeof response.body === "string" && response.body.length > limit) {
      throw new Error(`the document for ${did} is larger than ${limit} bytes`);
    }
    let document: unknown;
    try {
      document = JSON.parse(response.body);
    } catch {
      throw new Error(`the document for ${did} is not JSON`);
    }
    if (document === null || typeof document !== "object" || Array.isArray(document)) {
      throw new Error(`the document for ${did} is not an object`);
    }
    return documentForDid(document, did, url);
  }
}

/**
 * Check that a document is the one that was asked for.
 *
 * Separate from the fetch because it is the rule, not the transport: whatever a server answers, a
 * document whose `id` is another DID is refused, and a test can hold that without a network.
 */
export function documentForDid(document: unknown, did: string, url?: string): unknown {
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new Error(`the document for ${did} is not an object`);
  }
  const named = (document as { id?: unknown }).id;
  if (named !== did) {
    throw new Error(
      `the document${url ? ` at ${url}` : ""} is about ${JSON.stringify(named)}, and ${did} was asked for: a document for another DID answers a question nobody asked`,
    );
  }
  return document;
}
