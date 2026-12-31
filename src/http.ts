// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * One HTTP client for everything that talks to a registry (Seshat v0.4, Phase 8).
 *
 * The repository used the global `fetch` in three places — DID resolution, status list fetching
 * and federation — and that was fine until TLS between registries became a requirement: `fetch`
 * has no way to say "trust this certificate authority", so two registries with their own CA
 * could not verify each other. Node's `node:https` can, and a registry-to-registry call is
 * exactly the case where a private CA is normal.
 *
 * So there is one function here, on `node:http`/`node:https`, with the four things the callers
 * actually need and no framework: an `accept` header, a certificate authority, a timeout, and
 * following redirects (bounded, because an unbounded one is a way to be walked off the network
 * you meant to use).
 *
 * What it deliberately does not do: retries (a retry hides an outage a verifier should fail
 * closed on), caching (a stale answer is the thing status list freshness exists to prevent),
 * or certificate pinning (that belongs to a deployment, not to a reference implementation).
 */

import { request as nodeHttpRequest, type IncomingHttpHeaders } from "node:http";
import { request as nodeHttpsRequest } from "node:https";
import { isIP, type LookupFunction } from "node:net";
import { rootCertificates } from "node:tls";
import { URL } from "node:url";

export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number | null = null,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export interface HttpRequestOptions {
  /** Sent as `accept`, so a registry can answer with the representation the caller wants. */
  accept?: string;
  /**
   * One or more PEM certificate authorities to trust, *added to* the system store.
   *
   * This is what makes registry-to-registry TLS work with a private CA, and what the tests use
   * with a self-signed certificate. In Node, passing `ca` replaces the default trust store for
   * that request, so this module concatenates the caller's authorities with `tls.rootCertificates`:
   * a registry told to trust a private CA still trusts public certificates, which is what a
   * federation mixing the two needs. (SECURITY-REVIEW-2 8: the comment claimed this and the code
   * did not do it.) To trust only your own authority, pass it and nothing else from a caller that
   * wants that; `ca` here means "and also".)
   */
  ca?: string | string[];
  /** Milliseconds before the request is abandoned. Default 5000. */
  timeoutMs?: number;
  /** How many redirects to follow. Default 5. `0` refuses to follow any. */
  maxRedirects?: number;
  /** An absolute cancellation signal, including time spent opening a socket or reading a body. */
  signal?: AbortSignal;
  /** A constrained DNS lookup; using it requires a fresh, unpooled socket. */
  lookup?: LookupFunction;
  /** Do not reuse a socket from any other request. */
  freshConnection?: boolean;
  /** The largest response this client will buffer. Default 8 MiB; anything bigger fails closed. */
  maxBytes?: number;
  method?: string;
  headers?: Record<string, string>;
  /** Set for credentials outside standard auth headers, such as a service-specific token header. */
  credentialed?: boolean;
  body?: string;
  /**
   * Called once per hop, before each request is sent - so a redirect counts as the second request
   * it is. A caller that reports what a verification cost has to count here rather than around the
   * call: `httpRequest` follows redirects inside one call, and counting once per call made two
   * requests read as one (seventh pass).
   */
  onRequest?: () => void;
}

const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;

/** The system's own roots, plus whatever the caller supplied: `ca` replaces the store in Node. */
function withSystemRoots(ca: string | string[]): string[] {
  const supplied = Array.isArray(ca) ? ca : [ca];
  return [...rootCertificates, ...supplied];
}

export interface HttpResponse {
  status: number;
  /** The body as text. Every caller in this repository reads JSON or a JWS from it. */
  body: string;
  headers: IncomingHttpHeaders;
}

/** How the client reaches a registry, shared by the resolver, the status fetcher and federation. */
export interface HttpTransport {
  ca?: string | string[];
  timeoutMs?: number;
  maxRedirects?: number;
  /** Cancels the request, so a run that gives up stops the work as well as the waiting. (SECURITY: F8) */
  signal?: AbortSignal;
}

/**
 * How long a request may take when the caller names no deadline.
 *
 * Five seconds is a policy for a client reaching a registry across the internet, and it stays the default. It is
 * not a deadline a test that starts a server on loopback should be measured against: on a loaded runner a healthy
 * local server can take longer than any fixed number, and a suite that fails there is measuring the machine rather
 * than the claim. So the environment may state its own ceiling, and the suite states its own - one number per
 * caller, read when the request is made rather than when this module loaded.
 */
const DEFAULT_TIMEOUT_MS = 5000;

export function defaultTimeoutMs(): number {
  const configured = Number(process.env.SESHAT_HTTP_TIMEOUT_MS);
  return Number.isFinite(configured) && configured >= 1 ? Math.floor(configured) : DEFAULT_TIMEOUT_MS;
}
const DEFAULT_MAX_REDIRECTS = 5;

function single(url: string, options: HttpRequestOptions): Promise<HttpResponse> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  return new Promise<HttpResponse>((resolve, reject) => {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      reject(new HttpError(`${url} is not a URL`));
      return;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      reject(new HttpError(`${url} is not an http(s) URL`));
      return;
    }
    const isHttps = parsed.protocol === "https:";
    const send: typeof nodeHttpRequest = isHttps
      ? (nodeHttpsRequest as unknown as typeof nodeHttpRequest)
      : nodeHttpRequest;
    const request = send(
      url,
      {
        method: options.method ?? "GET",
        headers: {
          ...(options.accept ? { accept: options.accept } : {}),
          ...(options.body !== undefined
            ? { "content-length": String(Buffer.byteLength(options.body)) }
            : {}),
          ...(options.headers ?? {}),
        },
        ...(options.signal === undefined ? {} : { signal: options.signal }),
        ...(options.lookup === undefined ? {} : { lookup: options.lookup }),
        ...(options.freshConnection || options.lookup ? { agent: false } : {}),
        ...(isHttps && options.ca !== undefined ? { ca: withSystemRoots(options.ca) } : {}),
      },
      (response) => {
        const chunks: Buffer[] = [];
        let received = 0;
        response.on("data", (chunk: Buffer) => {
          received += chunk.length;
          // A hostile registry can answer with any size it likes, and every caller here buffers
          // the body: the status fetcher, the DID source, and above all the monitor, which reads
          // whole logs. A cap fails closed instead (SECURITY-REVIEW-2 7).
          if (received > maxBytes) {
            response.destroy();
            reject(new HttpError(`${url}: response is larger than ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          resolve({
            status: response.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
            headers: response.headers,
          });
        });
        response.on("error", (error: Error) => reject(new HttpError(`${url}: ${error.message}`)));
      },
    );
    const deadline = options.timeoutMs ?? defaultTimeoutMs();
    request.setTimeout(deadline, () => {
      request.destroy(new HttpError(`${url} did not answer within ${deadline}ms`));
    });
    request.on("error", (error: Error) => {
      // A certificate that does not verify arrives here, with Node's own reason kept: the
      // difference between "unreachable" and "untrusted" is the difference between an outage
      // and an attack, and a verifier has to be able to tell them apart.
      reject(new HttpError(`${url}: ${error.message}`));
    });
    if (options.body !== undefined) request.write(options.body);
    request.end();
  });
}

const CREDENTIAL_HEADERS = new Set(["authorization", "proxy-authorization", "cookie", "x-api-key"]);

export function hasCredentialHeaders(headers: Readonly<Record<string, unknown>>): boolean {
  return Object.keys(headers).some((key) => CREDENTIAL_HEADERS.has(key.toLowerCase()));
}

/** Literal loopback never requires DNS. Used for the client URL and the server socket. */
export function isLoopbackAddress(address: string): boolean {
  const host = address.toLowerCase().replace(/^::ffff:(?=127\.)/, "");
  if (isIP(host) === 4) return host.startsWith("127.");
  if (isIP(host) !== 6 || host.includes("%")) return false;
  return new URL(`http://[${host}]/`).hostname === "[::1]";
}

function literalLoopbackUrl(url: string): boolean {
  // WHATWG URLs also normalize short, decimal and hexadecimal IPv4 aliases to dotted notation.
  // Test the spelling supplied by the caller before normalization, not the normalized hostname.
  const rawHost = /^http:\/\/(?:\[([^\]]+)\]|([^:/?#]+))(?=[:/?#]|$)/i.exec(url);
  return rawHost !== null && isLoopbackAddress(rawHost[1] ?? rawHost[2] ?? "");
}

function requestUrl(url: string, base?: URL): URL {
  let parsed: URL;
  try {
    parsed = new URL(url, base);
  } catch {
    throw new HttpError("invalid HTTP request URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new HttpError("the request URL must use HTTP or HTTPS");
  if (parsed.username !== "" || parsed.password !== "") throw new HttpError("credentials in an HTTP URL are not supported");
  return parsed;
}

/**
 * Follow same-scheme redirects. Credentialed requests also require HTTPS (except literal loopback)
 * and cannot change origin, including a change of port. Refuse before dispatch, not after stripping
 * a header: the method and body could contain credentials too.
 */
export async function httpRequest(url: string, options: HttpRequestOptions = {}): Promise<HttpResponse> {
  const requestOptions = { ...options, ...(options.headers ? { headers: { ...options.headers } } : {}) };
  const credentialed = requestOptions.credentialed === true || hasCredentialHeaders(requestOptions.headers ?? {});
  const maxRedirects = requestOptions.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  let current = requestUrl(url);
  if (credentialed && current.protocol !== "https:" && !literalLoopbackUrl(url)) {
    throw new HttpError("credentialed requests require HTTPS except on literal loopback");
  }
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    requestOptions.onRequest?.();
    const response = await single(current.href, requestOptions);
    const location = response.headers.location;
    if (response.status < 300 || response.status >= 400 || typeof location !== "string") return response;
    if (hop === maxRedirects) throw new HttpError(`the request redirected more than ${maxRedirects} times`, response.status);
    const next = requestUrl(location, current);
    if (credentialed && next.origin !== current.origin) {
      throw new HttpError("a credentialed request cannot redirect to a different origin", response.status);
    }
    if (next.protocol !== current.protocol) throw new HttpError("a redirect cannot change the request scheme", response.status);
    current = next;
  }
  throw new HttpError(`the request redirected more than ${maxRedirects} times`);
}

/** A JSON body, parsed, or a thrown error naming the status. */
export async function httpJson<T>(url: string, options: HttpRequestOptions = {}): Promise<{ status: number; body: T }> {
  const response = await httpRequest(url, { ...options, accept: options.accept ?? "application/json" });
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.body) as unknown;
  } catch {
    throw new HttpError(`${url} did not answer with JSON`, response.status);
  }
  return { status: response.status, body: parsed as T };
}
