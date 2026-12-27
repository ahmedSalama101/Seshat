// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A public address for the revocation list.
 *
 * A status list is only worth what a verifier can find. Today a verifier is told the list's URL by
 * whatever it is checking - a passport's status entry, a registry's card - which means the list is
 * discoverable exactly as far as the thing being checked is honest. A registry that stops publishing,
 * or publishes a shorter list than it did, is invisible to anyone who has nothing else to compare
 * against.
 *
 * So this is a fixed address: `/.well-known/seshat-revocations.json` on the registry's own host,
 * carrying a signed directory of the lists that registry publishes. Three properties make it useful
 * rather than decorative:
 *
 * - **It is signed by the registry**, with the same DID key its card names, so a reader that already
 *   resolves DIDs checks it the same way it checks everything else here.
 * - **Every list it names is on its own host.** A directory that pointed at someone else's list would
 *   let a registry borrow another's revocations, so a list URL whose origin is not the directory's
 *   origin is refused by name.
 * - **Each list carries a digest and a size.** A list only grows, and a reader that kept the digest it
 *   saw last time can tell a republication from a rollback - which is the failure a discovery document
 *   with no memory cannot see.
 */

import { createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { isServerIdentifier } from "./aauth.js";
import { issuerBinding } from "./signer-binding.js";

export const REVOCATION_DIRECTORY_TYP = "seshat-revocation-directory+jwt";

/** Where a reader looks, without being told (RFC 8615). */
export const REVOCATION_DIRECTORY_PATH = "/.well-known/seshat-revocations.json";

export interface RevocationListEntry {
  /** The status list credential's id: the URL it is served at, as a passport's status entry names it. */
  id: string;
  url: string;
  purpose: "revocation" | "suspension";
  /** How many bits the list holds. It only grows. */
  size: number;
  updated_at: string;
  /** SHA-256 of the published list, so a rollback is visible to a reader that kept the last one. */
  digest: string;
}

export interface RevocationDirectoryClaims {
  /** The registry's DID. */
  iss: string;
  /** The origin this document is served from, so a copy elsewhere is detectable. */
  issuer_url: string;
  lists: RevocationListEntry[];
  iat: string;
  jti: string;
}

export interface BuildRevocationDirectoryOptions {
  registryDid: string;
  issuerUrl: string;
  lists: RevocationListEntry[];
  key: { keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

function problemWithList(entry: RevocationListEntry, issuerUrl: string): string | null {
  if (typeof entry.id !== "string" || entry.id === "") return "a list needs an id";
  if (typeof entry.url !== "string") return `${entry.id}: a list needs a URL`;
  let url: URL;
  let origin: URL;
  try {
    url = new URL(entry.url);
    origin = new URL(issuerUrl);
  } catch {
    return `${entry.id}: the URL is not absolute`;
  }
  if (url.protocol !== "https:") return `${entry.id}: a list is served over https`;
  if (url.search !== "" || url.hash !== "") return `${entry.id}: a list URL carries no query and no fragment`;
  if (url.origin !== origin.origin) return `${entry.id}: ${url.origin} is not this directory's origin (${origin.origin})`;
  if (entry.purpose !== "revocation" && entry.purpose !== "suspension") return `${entry.id}: purpose must be revocation or suspension`;
  if (!Number.isInteger(entry.size) || entry.size <= 0) return `${entry.id}: a size is a positive whole number of bits`;
  if (typeof entry.digest !== "string" || !/^[0-9a-f]{64}$/.test(entry.digest)) return `${entry.id}: a digest is 64 lowercase hex characters`;
  if (Number.isNaN(Date.parse(entry.updated_at))) return `${entry.id}: updated_at is not a time`;
  return null;
}

/** Sign the directory. */
export function buildRevocationDirectory(options: BuildRevocationDirectoryOptions): string {
  if (!isServerIdentifier(options.issuerUrl)) {
    throw new Error(`${JSON.stringify(options.issuerUrl)} is not a server identifier: https, lowercase, host only`);
  }
  if (options.lists.length === 0) throw new Error("a directory with no lists tells a reader nothing; publish it when there is one");
  const seen = new Set<string>();
  for (const entry of options.lists) {
    const problem = problemWithList(entry, options.issuerUrl);
    if (problem !== null) throw new Error(problem);
    if (seen.has(entry.id)) throw new Error(`the directory lists ${entry.id} twice`);
    seen.add(entry.id);
  }
  const claims: RevocationDirectoryClaims = {
    iss: options.registryDid,
    issuer_url: options.issuerUrl,
    lists: options.lists,
    iat: options.now.toISOString(),
    jti: randomUUID(),
  };
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: REVOCATION_DIRECTORY_TYP, kid: `${options.registryDid}#${options.key.keyId}` })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`, "utf8"), createPrivateKey({ key: options.key.privateKeyJwk as never, format: "jwk" }));
  return `${header}.${payload}.${signature.toString("base64url")}`;
}

export interface VerifyRevocationDirectoryOptions {
  resolveKey: (kid: string) => Record<string, unknown> | null;
  /** The origin the document was actually fetched from. A directory served somewhere else is refused. */
  fetchedFrom?: string;
  /** The registry the caller is asking about. */
  registryDid?: string;
}

export interface RevocationDirectoryVerdict {
  valid: boolean;
  claims: RevocationDirectoryClaims | null;
  errors: string[];
}

/** Check a directory against the host it was fetched from and the registry the caller expects. */
export function verifyRevocationDirectory(compact: string, options: VerifyRevocationDirectoryOptions): RevocationDirectoryVerdict {
  const errors: string[] = [];
  const parts = compact.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, errors: ["a revocation directory is a compact JWS with three parts"] };
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let claims: RevocationDirectoryClaims;
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as RevocationDirectoryClaims;
  } catch {
    return { valid: false, claims: null, errors: ["a directory's header or payload is not JSON"] };
  }
  if (header.typ !== REVOCATION_DIRECTORY_TYP) errors.push(`the object is typed ${JSON.stringify(header.typ)} rather than ${REVOCATION_DIRECTORY_TYP}`);
  if (header.alg !== "EdDSA") errors.push(`the directory is signed with ${JSON.stringify(header.alg)} rather than EdDSA`);
  const key = typeof header.kid === "string" ? options.resolveKey(header.kid) : null;
  const unbound = issuerBinding(header.kid, (claims as { iss?: unknown }).iss);
  if (unbound !== null) errors.push(unbound);
  if (key === null) {
    errors.push(`no key is held for ${JSON.stringify(header.kid)}`);
  } else {
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), createPublicKey({ key: key as never, format: "jwk" }), Buffer.from(parts[2] as string, "base64url"));
    } catch (error) {
      errors.push(`the directory could not be checked: ${(error as Error).message}`);
    }
    if (!verified) errors.push("the directory's signature does not verify");
  }
  if (!isServerIdentifier(claims.issuer_url)) errors.push(`${JSON.stringify(claims.issuer_url)} is not a server identifier`);
  if (options.registryDid !== undefined && claims.iss !== options.registryDid) {
    errors.push(`the directory was published by ${claims.iss}, not ${options.registryDid}`);
  }
  if (options.fetchedFrom !== undefined && isServerIdentifier(claims.issuer_url)) {
    // The document has to be the one that host published: a copy of a real directory served from
    // somewhere else would otherwise pass, and a reader would believe the wrong host's revocations.
    let fetched: URL;
    try {
      fetched = new URL(options.fetchedFrom);
    } catch {
      fetched = new URL("https://invalid.example");
    }
    if (fetched.origin !== new URL(claims.issuer_url).origin) {
      errors.push(`the directory says it is published at ${claims.issuer_url} and was fetched from ${fetched.origin}`);
    }
  }
  if (!Array.isArray(claims.lists) || claims.lists.length === 0) {
    errors.push("the directory names no lists");
  } else {
    const seen = new Set<string>();
    for (const entry of claims.lists) {
      const problem = problemWithList(entry, claims.issuer_url);
      if (problem !== null) errors.push(problem);
      if (seen.has(entry.id)) errors.push(`the directory lists ${entry.id} twice`);
      seen.add(entry.id);
    }
  }
  return { valid: errors.length === 0, claims, errors };
}

/** The entry for one list id, or null when this registry does not publish it. */
export function findList(directory: RevocationDirectoryClaims, id: string): RevocationListEntry | null {
  return directory.lists.find((entry) => entry.id === id) ?? null;
}
