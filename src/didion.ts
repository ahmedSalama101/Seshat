// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `did:ion` as a resolution source (SPEC §12.55, R-051).
 *
 * R-051 asks the resolver to support the methods a partner may already be using. `did:web` was the first
 * (§12.22); this is `did:ion`, the Sidetree method Microsoft runs on Bitcoin, which is the other method a
 * partner's agent is likely to have. What is built here is resolution and nothing else: this protocol does
 * not create, update or deactivate a `did:ion`, and it does not make one a Seshat passport.
 *
 * **How it resolves.** An ION node answers `GET <resolver>/identifiers/<did>` with a DID resolution result:
 * the document and its metadata. This module asks exactly that endpoint, on the resolver the caller names,
 * and applies the same three rules `did:web` gets:
 *
 *   - **HTTPS only.** A `did:ion` resolved over cleartext is a name anyone on the path can answer for, and
 *     the whole point of anchoring to Bitcoin is that the answer is checkable against something.
 *   - **The URL is built from the identifier.** The method-specific part is percent-decoded and re-encoded
 *     per path segment, so a DID cannot address another path on the resolver or another host.
 *   - **A document for another DID is refused.** Whatever the node answers, a document whose `id` is not the
 *     DID that was asked for answers a question nobody asked.
 *
 * **What this does not do.** It does not resolve a `did:ion` without a node: short-form ION DIDs are
 * resolved by looking up the anchor and the operations behind it, and long-form DIDs carry their own
 * initial state, which this module does not yet read. A caller that needs a `did:ion` verified with no
 * network gets a resolution error saying so rather than a document it cannot check.
 */

import { httpRequest } from "./http.js";
import type { DidDocumentMetadata, DidSource } from "./didresolver.js";

/** The method name this module resolves. */
export const DID_ION = "did:ion";

/**
 * The alphabet an ION method-specific part uses: the Sidetree long-form suffix is base64url, and the
 * short form is base32-ish, so both are covered by the same set. No `/`, `?` or `#`: those would address
 * something other than a DID.
 */
const METHOD_SPECIFIC = /^[A-Za-z0-9._:-]+$/;

/** Whether a string is a `did:ion` this module will fetch. */
export function isDidIon(value: unknown): value is string {
  if (typeof value !== "string" || !value.startsWith(`${DID_ION}:`)) return false;
  const rest = value.slice(DID_ION.length + 1);
  if (rest.length === 0 || !METHOD_SPECIFIC.test(rest)) return false;
  if (/[?#/\\]/.test(rest)) return false;
  return rest.split(":").every((segment) => segment.length > 0 && segment !== "." && segment !== "..");
}

/**
 * The URL a `did:ion` resolves at, on the node the caller names.
 *
 * The node is configuration, not a global constant: ION is a network of nodes, and which one a verifier
 * trusts is the verifier's decision, the same way a registry is.
 */
export function didIonToUrl(resolverUrl: string, did: string): string {
  if (!isDidIon(did)) throw new Error(`${JSON.stringify(did)} is not a did:ion this resolver will fetch`);
  const base = resolverUrl.replace(/\/+$/, "");
  if (!/^https:\/\//.test(base)) throw new Error(`the ION resolver must be an https URL, got ${JSON.stringify(resolverUrl)}`);
  const id = did.slice(DID_ION.length + 1);
  return `${base}/identifiers/${encodeURIComponent(id)}`;
}

export interface DidIonSourceOptions {
  /** The ION node's base URL, e.g. `https://ion.tbd.network`. Required: there is no default node. */
  resolverUrl: string;
  /** Called with each request, so a caller can count what a resolution cost. */
  onRequest?: () => void;
  /** Refuse documents larger than this, so an answer cannot be a denial of service. */
  maxBytes?: number;
  timeoutMs?: number;
}

/** A DID source backed by an ION node's resolution endpoint. */
export class DidIonSource implements DidSource {
  readonly name = "did:ion";

  constructor(private readonly options: DidIonSourceOptions) {
    if (typeof options.resolverUrl !== "string" || !/^https:\/\//.test(options.resolverUrl)) {
      throw new Error("a did:ion source needs the https URL of an ION node: there is no node this protocol speaks for");
    }
  }

  async get(did: string): Promise<unknown | null> {
    return (await this.getResolution(did))?.document ?? null;
  }

  async getResolution(did: string): Promise<{ document: unknown; metadata: DidDocumentMetadata } | null> {
    if (!isDidIon(did)) return null;
    const url = didIonToUrl(this.options.resolverUrl, did);
    this.options.onRequest?.();
    const response = await httpRequest(url, {
      accept: "application/did-resolution+json, application/did+json, application/json",
      ...(this.options.timeoutMs !== undefined ? { timeoutMs: this.options.timeoutMs } : {}),
    });
    if (response.status === 404) return null;
    if (response.status !== 200) throw new Error(`did:ion ${did} answered ${response.status} from ${this.options.resolverUrl}`);
    const limit = this.options.maxBytes ?? 512 * 1024;
    if (typeof response.body === "string" && response.body.length > limit) {
      throw new Error(`the resolution result for ${did} is larger than ${limit} bytes`);
    }
    let body: unknown;
    try {
      body = JSON.parse(response.body);
    } catch {
      throw new Error(`the resolution result for ${did} is not JSON`);
    }
    return ionResolutionFor(body, did, url);
  }
}

/**
 * Read a node's answer as a resolution result, or refuse it.
 *
 * Separate from the fetch because it is the rule rather than the transport: an ION node answers with
 * `{ didDocument, didDocumentMetadata }`, some gateways strip the wrapper and answer with the document,
 * and either way a document whose `id` is another DID answers a question nobody asked.
 */
export function ionResolutionFor(
  body: unknown,
  did: string,
  url?: string,
): { document: unknown; metadata: DidDocumentMetadata } {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new Error(`the resolution result for ${did} is not an object`);
  }
  const wrapped = body as { didDocument?: unknown; didDocumentMetadata?: DidDocumentMetadata };
  const document = "didDocument" in wrapped ? wrapped.didDocument : body;
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new Error(`the document for ${did} is not an object`);
  }
  const named = (document as { id?: unknown }).id;
  if (named !== did) {
    throw new Error(
      `the document${url ? ` at ${url}` : ""} is about ${JSON.stringify(named)}, and ${did} was asked for: a document for another DID answers a question nobody asked`,
    );
  }
  return { document, metadata: wrapped.didDocumentMetadata ?? {} };
}
