// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Federation (Seshat v0.4, Phase 7): more than one registry, without two of them disagreeing.
 *
 * A single registry is easy to trust and impossible to scale: whoever runs it decides
 * everything. Several registries are the obvious answer and the obvious problem — if two of
 * them hold a record for the same `did:seshat`, which one is right?
 *
 * ## The model, and where it comes from
 *
 * The trust mechanics are OpenID Federation 1.0 (Final, 17 February 2026): a relying party
 * picks the **trust anchors** it accepts, an anchor issues a **signed statement about a
 * subordinate** (there, a Subordinate Statement; here, a row in a signed trust list), each
 * statement may carry **constraints** that bound what the subordinate may delegate
 * (`max_path_length` there, `max_path_length` here), and the relying party **resolves and
 * verifies the chain itself** rather than asking anyone whether it is good. That model is
 * what makes a verifier's decision local: no central authority is consulted, and the answer
 * is a proof it checked.
 *
 * Two things are borrowed from elsewhere and one thing is Seshat's own:
 *
 *   - the **shape** of the statement is eIDAS's List of Trusted Lists: one signed document
 *     that points at the lists it trusts, rather than one statement per subordinate. (The
 *     LOTL itself is rejected as a model: it is published by a single authority, so every
 *     verifier follows the same root. See docs/SPEC.md §18.2.)
 *   - the **serial number** is Certificate Transparency's lesson (RFC 9162): an append-only
 *     log makes misbehaviour detectable because a verifier can tell that it is being shown an
 *     older state. Seshat has no log and no monitors, so it takes the cheap half — a monotonic
 *     `serial` on every trust list, so a registry that rolls its own trust list back to hide a
 *     newly trusted registry is caught by any verifier that remembers the last serial it saw.
 *   - the **single home** is Seshat's, and it is the one property OpenID Federation deliberately
 *     does not have: there, an entity may belong to several federations with several
 *     superiors, and two of them may hold different statements about it without either being
 *     wrong. Seshat needs exactly one authority per DID, so a passport names its home registry in
 *     its own signed C1 credential, a registry refuses to register a passport that names
 *     another registry, and a verifier refuses a document whose home differs from the
 *     passport's. That is what makes resolution deterministic.
 *
 * ## What this does not give you
 *
 * Stated here, and in docs/SPEC.md §18.4, rather than buried:
 *
 *   - **The trust list is a policy, and each operator sets their own.** Nothing here makes two
 *     operators agree, and nothing makes a trust list correct. It makes each verifier's
 *     decision explicit and signed.
 *   - **A malicious home registry can lie about its own registrations.** It can serve a
 *     document, a record and a status list that are internally consistent and still false.
 *   - **A registry's identity rests on its own card.** A registry DID is a `did:seshat` like
 *     any other, so its card is self-signed; the chain binds a URL to that DID, and TLS to the
 *     host. There is no root above the anchors, because a root is the central authority this
 *     design exists to avoid.
 *   - **A DID's holder can equivocate.** Nothing stops one agent from signing two passports
 *     that name two different homes and registering each at its home. Each registry then holds
 *     a true record, and only a verifier that compares the two answers can see the fork. KERI
 *     solves this with one key-event log per identifier and duplicity evidence; `did:seshat`
 *     commits to entropy rather than to key state, so it has no log to be unique, and Seshat has
 *     no monitors and no gossip. This is the honest residual, and it is the same gap
 *     Certificate Transparency closes with logs.
 *   - **Nothing is cached or gossiped.** A verifier reads the home registry live. An outage is
 *     a refusal (fail closed), not a stale answer.
 */

import { isDateSeconds, isoOrNull, isoText } from "./time.js";
import { CompactSign, compactVerify } from "jose";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase, roleOfFragment } from "./didseshat.js";
import { HttpDidSource, SeshatResolver, type DidResolutionResult } from "./didresolver.js";
import { findKey, instantOf } from "./identity.js";
import { checkDiscoveryDeadline, DiscoveryDeadlineExceeded } from "./discovery-deadline.js";
import { httpRequest } from "./http.js";
import { duplicateMemberName, hashOf } from "./canonical.js";
import { observationsForLegacySerials, trustListObservationProblem, type TrustListObservation } from "./trust-list-memory.js";
import { verifyRegistryCard, type RegistryCard } from "./registry-card.js";
import {
  addressClassWords,
  allowLocalRegistries,
  classifyRegistryAddress,
  isLocalAddress,
  setAllowLocalRegistries,
} from "./registry-address.js";

// Re-exported here because this is where callers reach for it: the CLI, the suite's fixture and the tests all name it
// as part of the federation surface. The state itself lives in `registry-address.ts`, which the status-list fetcher
// also reads, so one door covers every credential-supplied URL.
export { allowLocalRegistries, setAllowLocalRegistries };
import { checkEquivocationEvidence, type EquivocationProof } from "./log.js";
import { credentialsHash, decodeCredentialHeader, decodeLayerCredential, PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { HttpStatusListFetcher, type StatusListFetcher } from "./statuslist.js";
import { verifyPassport, type CheckResult, type VerifyPolicy, type VerifyResult } from "./verify.js";
import { verifyIssuerVouch } from "./vouch.js";
import { LAYER_KEYS, VC_CONTEXT, type AgentKeyPair, type C1CoreIdentity, type CredentialStatus, type PassportEnvelope } from "./types.js";

export { verifyRegistryCard, type RegistryCard };

export const TRUST_LIST_TYPE = "SeshatRegistryTrustListCredential";
export const TRUST_LIST_SUBJECT_TYPE = "SeshatRegistryTrustList";

/** How long a published trust list stays valid. A stale trust list is a stale policy. */
export const DEFAULT_TRUST_LIST_VALIDITY_SECONDS = 24 * 60 * 60;

/** How many trust-list hops a verifier follows from one of its anchors by default. */
export const DEFAULT_MAX_CHAIN_DEPTH = 3;

/**
 * One registry as another registry's trust list names it.
 *
 * `max_path_length` is OpenID Federation's constraint, applied per entry: how many further
 * levels *below* this registry the listing registry is willing to stand behind. The default,
 * 0, means "I vouch for this registry, and not for whoever it names" — the safest reading, and
 * the one a registry gets by simply listing someone.
 */
export interface RegistryEndpoint {
  did: string;
  url: string;
  max_path_length?: number;
}

/** Build a registry endpoint, refusing anything that is not a DID plus an HTTP(S) URL. */
export function registryEndpoint(did: string, url: string, maxPathLength?: number): RegistryEndpoint {
  if (!isDidSeshat(did)) {
    throw new PassportError(`a registry endpoint needs a did:seshat identifier, got ${JSON.stringify(did)}`);
  }
  if (typeof url !== "string" || !/^https?:\/\//.test(url)) {
    throw new PassportError(`registry ${did} needs an http(s) URL, got ${JSON.stringify(url)}`);
  }
  // F1: an endpoint is fetched, so the address decides what the verifier reaches. Loopback, link-local (cloud
  // metadata), private ranges and the unspecified address are refused by name, and the refusal is the default:
  // only `setAllowLocalRegistries(true)` lets one through, and only outside production.
  const address = classifyRegistryAddress(url);
  if (isLocalAddress(address) && !allowLocalRegistries()) {
    throw new PassportError(
      `registry ${did} is published at ${url}, whose host ${address.host} is ${addressClassWords(address)}: a verifier follows the addresses a credential names, so this one is refused rather than fetched`,
    );
  }
  const endpoint: RegistryEndpoint = { did, url: url.replace(/\/+$/, "") };
  if (maxPathLength !== undefined) {
    if (!Number.isInteger(maxPathLength) || maxPathLength < 0) {
      throw new PassportError(`max_path_length must be a non-negative integer, got ${String(maxPathLength)}`);
    }
    endpoint.max_path_length = maxPathLength;
  }
  return endpoint;
}

/** How far below a listed registry the listing registry allows a verifier to go. */
export function pathLengthAllowance(endpoint: RegistryEndpoint): number {
  return endpoint.max_path_length ?? 0;
}

/** `did:seshat:<id>@http://host:port` — the form the command line takes. */
export function parseRegistryEndpoint(spec: string): RegistryEndpoint {
  const at = spec.lastIndexOf("@");
  if (at <= 0) {
    throw new PassportError(
      `a registry is written <did>@<url>, for example did:seshat:...@http://127.0.0.1:8080, got ${JSON.stringify(spec)}`,
    );
  }
  return registryEndpoint(spec.slice(0, at).trim(), spec.slice(at + 1).trim());
}

export function parseRegistryEndpoints(specs: string[]): RegistryEndpoint[] {
  const seen = new Set<string>();
  const out: RegistryEndpoint[] = [];
  for (const spec of specs) {
    for (const part of spec.split(",")) {
      const trimmed = part.trim();
      if (trimmed === "") continue;
      const endpoint = parseRegistryEndpoint(trimmed);
      if (seen.has(endpoint.did)) continue;
      seen.add(endpoint.did);
      out.push(endpoint);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Trust list credentials
// ---------------------------------------------------------------------------

export interface TrustListPayload {
  iss: string;
  jti: string;
  nbf: number;
  iat: number;
  exp: number;
  seshat: {
    type: string[];
    context: string[];
  };
  credentialSubject: {
    id: string;
    type: typeof TRUST_LIST_SUBJECT_TYPE;
    /**
     * Monotonic per registry: every list a registry publishes has a higher serial than the one
     * before it. A verifier that remembers the last serial it saw can refuse a rollback.
     */
    serial: number;
    /** The registries whose registrations this registry accepts, and where they answer. */
    registries: RegistryEndpoint[];
  };
}

export interface IssueTrustListOptions {
  /** The registry publishing the list. */
  issuerDid: string;
  /** Its verification key: a trust list is a claim about others, not about itself. */
  issuerKey: AgentKeyPair;
  /** Identifier of the list, conventionally `<registry-url>/trustlist`. */
  id: string;
  /** Strictly greater than every serial this registry has published before. */
  serial: number;
  registries: RegistryEndpoint[];
  now?: Date;
  validForSeconds?: number;
}

/**
 * Issue a registry's trust list.
 *
 * A credential like any other: signed by the registry's verification key, short-lived, and
 * verified by the reader before a single entry is believed. An empty list is meaningful — it
 * says this registry accepts nobody else's registrations, which is the honest default for a
 * registry that has not been asked to trust anyone.
 */
export async function issueTrustListCredential(options: IssueTrustListOptions): Promise<string> {
  if (options.issuerKey.role !== "verification") {
    throw new PassportError(`a trust list must be signed with a verification key, got a ${options.issuerKey.role} key`);
  }
  if (!isDidSeshat(options.issuerDid)) {
    throw new PassportError("a trust list issuer must be a did:seshat identifier");
  }
  if (!Number.isSafeInteger(options.serial) || options.serial < 1) {
    throw new PassportError(`a trust list serial must be a positive safe integer, got ${String(options.serial)}`);
  }
  const registries: RegistryEndpoint[] = [];
  const seen = new Set<string>();
  for (const entry of options.registries) {
    const endpoint = registryEndpoint(entry.did, entry.url, entry.max_path_length);
    if (endpoint.did === options.issuerDid) continue;
    if (seen.has(endpoint.did)) continue;
    seen.add(endpoint.did);
    registries.push(endpoint);
  }

  const now = options.now ?? new Date();
  const iat = Math.floor(now.getTime() / 1000);
  const payload: TrustListPayload = {
    iss: options.issuerDid,
    jti: options.id,
    nbf: iat,
    iat,
    exp: iat + (options.validForSeconds ?? DEFAULT_TRUST_LIST_VALIDITY_SECONDS),
    seshat: {
      type: ["VerifiableCredential", TRUST_LIST_TYPE],
      context: [VC_CONTEXT],
    },
    credentialSubject: {
      id: `${options.id}#list`,
      type: TRUST_LIST_SUBJECT_TYPE,
      serial: options.serial,
      registries,
    },
  };
  const key = await signingKey(options.issuerKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.issuerDid, options.issuerKey.keyId),
    })
    .sign(key);
}

/** Read a trust list without verifying it. Nothing here is trustworthy until verified. */
export function decodeTrustListCredential(credential: string): TrustListPayload {
  const parts = credential.split(".");
  if (parts.length !== 3) throw new PassportError("trust list is not a compact JWS");
  const text = Buffer.from(parts[1] as string, "base64url").toString("utf8");
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new PassportError("trust list payload is not valid base64url JSON");
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) throw new PassportError("trust list payload is not an object");
  const repeated = duplicateMemberName(text);
  if (repeated !== null) throw new PassportError(`trust list payload has a duplicate JSON member: ${JSON.stringify(repeated).slice(0, 60)}`);
  return payload as TrustListPayload;
}

export interface TrustListVerdict {
  valid: boolean;
  issuer: string | null;
  id: string | null;
  serial: number | null;
  /** Canonical signed payload digest, present only for verified lists. */
  digest?: string;
  entries: RegistryEndpoint[];
  errors: string[];
  issuedAt: string | null;
  expiresAt: string | null;
}

/**
 * Verify a trust list credential against the card of the registry that published it.
 *
 * Every way of not getting a trustworthy list — a bad signature, a list that is not a list, an
 * expired one, one whose serial went backwards — returns `valid: false` with the entries
 * dropped, so a caller that fails closed needs only to ask whether it is valid.
 */
export async function verifyTrustListCredential(options: {
  credential: string;
  issuerCard: string;
  /** The registry this list is supposed to come from. */
  expectedIssuer?: string;
  /**
   * The highest serial seen from this registry. Lower means rollback; an equal serial
   * accepts only the same signed payload when the caller also holds its digest.
   */
  lastSeenSerial?: number;
  lastSeenDigest?: string;
  now?: Date;
  clockSkewSeconds?: number;
  /** Cooperative discovery deadline; ordinary verification can omit it. */
  shouldStop?: () => boolean;
}): Promise<TrustListVerdict> {
  try {
    return await verifyTrustListCredentialUnguarded(options);
  } catch (error) {
    if (error instanceof DiscoveryDeadlineExceeded) throw error;
    // Total by contract: a trust list shaped in a way no check expected is a refusal, not a throw
    // into whatever request handler asked (SECURITY-REVIEW-FUZZ 7).
    return {
      valid: false,
      issuer: null,
      id: null,
      serial: null,
      entries: [],
      issuedAt: null,
      expiresAt: null,
      errors: [`the verifier could not read this trust list (${error instanceof Error ? error.name : "error"})`],
    };
  }
}

async function verifyTrustListCredentialUnguarded(options: {
  credential: string;
  issuerCard: string;
  expectedIssuer?: string;
  lastSeenSerial?: number;
  lastSeenDigest?: string;
  now?: Date;
  clockSkewSeconds?: number;
  /** Cooperative discovery deadline; ordinary verification can omit it. */
  shouldStop?: () => boolean;
}): Promise<TrustListVerdict> {
  const now = options.now ?? new Date();
  const skew = options.clockSkewSeconds ?? 60;
  const empty: TrustListVerdict = {
    valid: false,
    issuer: null,
    id: null,
    serial: null,
    entries: [],
    errors: [],
    issuedAt: null,
    expiresAt: null,
  };

  checkDiscoveryDeadline(options.shouldStop);
  let payload: TrustListPayload;
  let header: Record<string, unknown>;
  try {
    payload = decodeTrustListCredential(options.credential);
    header = decodeCredentialHeader(options.credential);
    if (Array.isArray(header)) throw new PassportError("trust list protected header is not an object");
    const protectedText = Buffer.from(options.credential.split(".")[0] as string, "base64url").toString("utf8");
    const repeated = duplicateMemberName(protectedText);
    if (repeated !== null) throw new PassportError(`trust list protected header has a duplicate JSON member: ${JSON.stringify(repeated).slice(0, 60)}`);
  } catch (error) {
    return { ...empty, errors: [error instanceof Error ? error.message : "unreadable trust list"] };
  }

  const errors: string[] = [];
  const issuer = typeof payload.iss === "string" ? payload.iss : null;
  const id = typeof payload.jti === "string" ? payload.jti : null;
  const serial = typeof payload.credentialSubject?.serial === "number" ? payload.credentialSubject.serial : null;

  if (header.alg !== "EdDSA" || typeof header.kid !== "string") {
    errors.push("a trust list must be a compact JWS with alg=EdDSA and a kid");
  }
  const types = Array.isArray(payload.seshat?.type) ? payload.seshat.type : [];
  if (!types.includes(TRUST_LIST_TYPE)) errors.push(`seshat.type must include ${TRUST_LIST_TYPE}`);
  if (issuer === null || !isDidSeshat(issuer)) errors.push("the trust list names no did:seshat issuer");
  if (options.expectedIssuer !== undefined && issuer !== options.expectedIssuer) {
    errors.push(`this trust list is issued by ${String(issuer)}, not ${options.expectedIssuer}`);
  }
  if (payload.credentialSubject?.type !== TRUST_LIST_SUBJECT_TYPE) {
    errors.push(`credentialSubject.type must be ${TRUST_LIST_SUBJECT_TYPE}`);
  }
  if (serial === null || !Number.isSafeInteger(serial) || serial < 1) {
    errors.push("the trust list has no serial, so a rollback could not be detected");
  } else if (options.lastSeenSerial !== undefined && serial < options.lastSeenSerial) {
    // A lower serial is older state. Equal serials are compared by digest after verification.
    errors.push(
      `the trust list serial ${serial} is older than the ${options.lastSeenSerial} this verifier already saw from ${String(issuer)}: a rolled-back trust list is refused`,
    );
  }

  // The entries are the whole point, so a malformed one is an error rather than a skip: a
  // trust list a verifier cannot read is not a list that trusts nobody.
  const entries: RegistryEndpoint[] = [];
  const raw = payload.credentialSubject?.registries;
  if (!Array.isArray(raw)) {
    errors.push("credentialSubject.registries must be an array");
  } else {
    // One DID is one edge, and the first entry for it is the one that counts (SPEC §16.3). A later
    // entry must not replace its url or widen its max_path_length: the serial is what tells a
    // verifier it is reading a newer list, and a list that could change what it said about a
    // registry without moving the serial would make the serial mean nothing. A list that names its
    // own issuer adds no edge, because a registry vouching for itself proves nothing.
    const seen = new Set<string>();
    for (const [index, entry] of raw.entries()) {
      checkDiscoveryDeadline(options.shouldStop);
      if (entry === null || typeof entry !== "object") {
        errors.push(`registries[${index}] is not an object`);
        continue;
      }
      try {
        const endpoint = registryEndpoint(entry.did, entry.url, entry.max_path_length);
        if (endpoint.did === issuer || seen.has(endpoint.did)) continue;
        seen.add(endpoint.did);
        entries.push(endpoint);
      } catch (error) {
        errors.push(`registries[${index}]: ${error instanceof Error ? error.message : "?"}`);
      }
    }
  }

  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (payload.iat !== undefined && !isDateSeconds(payload.iat)) {
    errors.push("the trust list iat is not a date a verifier can read");
  }
  if (payload.nbf !== undefined && !isDateSeconds(payload.nbf)) {
    errors.push("the trust list nbf is not a date a verifier can read");
  }
  if (!isDateSeconds(payload.exp)) {
    errors.push("the trust list has no exp");
  } else if (nowSeconds > payload.exp + skew) {
    errors.push(`the trust list expired at ${isoText(payload.exp)}`);
  }
  if (isDateSeconds(payload.nbf) && payload.nbf > nowSeconds + skew) {
    errors.push(`the trust list is not valid until ${isoText(payload.nbf)}`);
  }

  if (errors.length === 0 && typeof header.kid === "string" && issuer !== null) {
    try {
      const card = decodeLayerCredential(options.issuerCard);
      if (card.seshat?.layer !== "C1_core_identity" || card.iss !== issuer || card.sub !== issuer) {
        errors.push(`the card supplied for ${issuer} is not that DID's own C1 credential`);
      } else {
        const { did, fragment } = parseKeyId(header.kid);
        if (did !== issuer) errors.push(`kid names ${did} but the list is issued by ${issuer}`);
        const record = findKey(card.layer as C1CoreIdentity, fragment, { at: instantOf(payload.iat) });
        if (!record) {
          errors.push(`key ${fragment} is not in ${issuer}'s archive`);
        } else if (record.role !== "verification" || roleOfFragment(fragment) !== "verification") {
          errors.push("a trust list must be signed by the registry's verification key");
        } else {
          await compactVerify(options.credential, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
        }
      }
    } catch (error) {
      errors.push(`the trust list signature does not verify: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  checkDiscoveryDeadline(options.shouldStop);
  const issuedAt = isoOrNull(payload.iat);
  const expiresAt = isoOrNull(payload.exp);
  if (errors.length > 0) return { ...empty, issuer, id, serial, errors, issuedAt, expiresAt };
  const digest = hashOf(payload);
  if (serial !== null && serial === options.lastSeenSerial && options.lastSeenDigest !== undefined) {
    const problem = trustListObservationProblem({ serial, digest }, { serial, digest: options.lastSeenDigest });
    if (problem !== null) return { ...empty, issuer, id, serial, errors: [problem], issuedAt, expiresAt };
  }
  return { valid: true, issuer, id, serial, digest, entries, errors: [], issuedAt, expiresAt };
}

// ---------------------------------------------------------------------------
// Reaching registries
// ---------------------------------------------------------------------------

export interface FederationFetchOptions {
  /** Milliseconds before a request is abandoned. Default 5000. */
  timeoutMs?: number;
  /** Fired once per HTTP hop; see `HttpRequestOptions.onRequest`. */
  onRequest?: () => void;
  /**
   * PEM certificate authorities to trust on top of the system store.
   *
   * Two registries that know each other usually do not have public certificates, so this is how
   * a verifier — or a registry verifying on its own behalf — trusts the home registry's TLS.
   * The tests run the whole path with a self-signed certificate this way.
   */
  ca?: string | string[];
  /**
   * Refuse a registry endpoint that is not HTTPS. Off by default so a local registry on
   * 127.0.0.1 works; a deployment that talks to registries over a network turns it on, and then
   * a plain-http trust list entry is a refusal with a reason rather than a silent downgrade.
   */
  requireHttps?: boolean;
  /**
   * Cancels the whole verification's requests when the run gives up.
   *
   * A deadline that only stops waiting leaves the sockets and the work running: the slot is freed and the CPU is
   * not, which is what an availability finding is about. (SECURITY: F8)
   */
  signal?: AbortSignal;
}

interface RawResponse {
  status: number;
  text: string;
}

async function request(url: string, accept: string, options: FederationFetchOptions): Promise<RawResponse> {
  let response;
  try {
    response = await httpRequest(url, {
      accept,
      ...(options.onRequest !== undefined ? { onRequest: options.onRequest } : {}),
      ...(options.ca !== undefined ? { ca: options.ca } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
    });
  } catch (error) {
    throw new PassportError(`could not reach ${url}: ${error instanceof Error ? error.message : "?"}`);
  }
  return { status: response.status, text: response.body };
}

export interface RegistryHealth {
  registry_did: string;
  list_id: string;
  trust_list: string | null;
}

export interface LocatedRegistry {
  found: boolean;
  endpoint: RegistryEndpoint | null;
  /** Registry DIDs from an anchor to the target, inclusive. */
  chain: RegistryEndpoint[];
  errors: string[];
}

async function readRegistryCard(endpoint: RegistryEndpoint, text: string, strict = false): Promise<RegistryCard> {
  let body: { did?: unknown; c1_credential?: unknown };
  try {
    body = JSON.parse(text) as { did?: unknown; c1_credential?: unknown };
    if (strict && duplicateMemberName(text) !== null) throw new PassportError("/card has duplicate JSON members");
  } catch (error) {
    if (error instanceof PassportError) throw error;
    throw new PassportError(`${endpoint.url}/card did not answer with JSON`);
  }
  if (!body || typeof body.c1_credential !== "string") {
    throw new PassportError(`${endpoint.url}/card returned no C1 credential`);
  }
  // The field has to be there and be this registry's DID. Accepting a card with no `did` left the
  // binding to whichever caller happened to re-check it, which is not a guard (fifth pass).
  if (typeof body.did !== "string" || body.did !== endpoint.did) {
    // The body's own value is not echoed: it is an unauthenticated response, and a message that prints it is how a
    // verifier ends up relaying whatever an internal service answered (F1, second half).
    throw new PassportError(`${endpoint.url}/card names a different DID than ${endpoint.did}, so it is not this registry's card`);
  }
  const verdict = await verifyRegistryCard(body.c1_credential, endpoint.did);
  if (!verdict.valid || !verdict.card) {
    throw new PassportError(`${endpoint.url}/card does not verify: ${verdict.errors.join("; ")}`);
  }
  return verdict.card;
}

/** A scoped reader supplied by discovery, not the ordinary federation transport. */
export type DiscoveryScopeRead = (
  endpoint: RegistryEndpoint,
  path: "/card" | "/trustlist",
) => Promise<{ status: number; text: string }>;

export interface DiscoveryScope {
  paths: RegistryEndpoint[][];
  attempted: number;
  errors: string[];
}

/**
 * A verifier's view of a set of registries: their cards, their trust lists, their records and
 * the documents they serve.
 *
 * Every method fails loudly on transport and protocol errors and leaves "this registry says no"
 * to the caller, because the two are different answers: an outage must never be read as a
 * negative fact about a DID.
 */
export class RegistryDirectory {
  private readonly anchors: RegistryEndpoint[];
  private readonly maxChainDepth: number;
  private readonly fetchOptions: FederationFetchOptions;
  private readonly now: () => Date;
  /** Highest trust-list serial seen per registry DID, when the caller wants rollback checks. */
  private readonly seenSerials: Map<string, number> | null;
  private readonly seenTrustLists: Map<string, TrustListObservation>;

  constructor(options: {
    /** The registries this verifier trusts directly, and where it reaches each one. */
    anchors: RegistryEndpoint[];
    maxChainDepth?: number;
    timeoutMs?: number;
    /** Cancels every request this walk sends, when the run that owns it gives up. (SECURITY: F8) */
    signal?: AbortSignal;
    /** PEM authorities to trust, for a registry whose TLS is signed by a private CA. */
    ca?: string | string[];
    /** Refuse a registry endpoint that is not HTTPS. */
    requireHttps?: boolean;
    now?: () => Date;
    /**
     * Where to remember the newest trust-list serial per registry. Pass a map to keep it across
     * verifications (a long-running verifier); leave it out and every verification starts fresh.
     */
    /** Used only during discovery's configuration normalization. */
    shouldStop?: () => boolean;
    seenSerials?: Map<string, number>;
    /** Share or persist both the serial and digest of each verified trust list. */
    seenTrustLists?: Map<string, TrustListObservation>;
    /**
     * Called once for every request this directory makes, before it is sent, with what it was for.
     * A request that fails or times out still counts: it reached for a registry, and the count is
     * about the work a passport bought.
     */
    onRequest?: (purpose: RegistryRequestPurpose) => void;
  }) {
    if (!Array.isArray(options.anchors) || options.anchors.length === 0) {
      throw new PassportError("federated verification needs at least one registry to trust");
    }
    this.anchors = [];
    for (const anchor of options.anchors) {
      checkDiscoveryDeadline(options.shouldStop);
      this.anchors.push(registryEndpoint(anchor.did, anchor.url, anchor.max_path_length));
      checkDiscoveryDeadline(options.shouldStop);
    }
    this.maxChainDepth = options.maxChainDepth ?? DEFAULT_MAX_CHAIN_DEPTH;
    if (!Number.isInteger(this.maxChainDepth) || this.maxChainDepth < 0) {
      throw new PassportError("maxChainDepth must be a non-negative integer");
    }
    // TLS is the default for a trust-chain walk, not an opt-in (F1): the only thing binding a response to the
    // registry that the signed trust list named is the transport, so a plain-http hop is refused unless the caller
    // says otherwise *and* the endpoint is local and explicitly allowed.
    this.explicitRequireHttps = options.requireHttps === true;
    this.fetchOptions = {
      ...(options.ca !== undefined ? { ca: options.ca } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
      requireHttps: options.requireHttps !== false,
    };
    this.now = options.now ?? (() => new Date());
    this.seenSerials = options.seenSerials ?? null;
    this.seenTrustLists = options.seenTrustLists ?? (this.seenSerials ? observationsForLegacySerials(this.seenSerials) : new Map());
    this.onRequest = options.onRequest ?? null;
  }

  private readonly onRequest: ((purpose: RegistryRequestPurpose) => void) | null;

  /** Whether the caller asked for TLS in so many words, which wins over the local exception. */
  private readonly explicitRequireHttps: boolean = false;

  /**
   * The only place this directory talks to a registry, so the only place a request can be missed.
   *
   * The count is handed to `httpRequest`, which fires it once per hop: a registry that answers with
   * a redirect has cost the verifier two requests, and counting around the call counted one.
   */
  private async get(url: string, accept: string, purpose: RegistryRequestPurpose): Promise<RawResponse> {
    return await request(url, accept, {
      ...this.fetchOptions,
      ...(this.onRequest !== null ? { onRequest: () => this.onRequest?.(purpose) } : {}),
    });
  }

  /** Refuse a plain-http registry when this verifier requires TLS. */
  private checkTransport(endpoint: RegistryEndpoint): void {
    // A local endpoint that the operator explicitly allowed may speak plain http: it never leaves the machine, and
    // requiring TLS from it would make the development path need a certificate for 127.0.0.1.
    // The exception is for the default rule, not for a caller that said `requireHttps: true` in so many words: that
    // caller gets the refusal it asked for, even on a local address.
    const localException =
      !this.explicitRequireHttps && allowLocalRegistries() && isLocalAddress(classifyRegistryAddress(endpoint.url));
    if (this.fetchOptions.requireHttps && !localException && !endpoint.url.startsWith("https://")) {
      throw new PassportError(
        `${endpoint.did} is published at ${endpoint.url}, which is not HTTPS, and this verifier only talks to registries over TLS`,
      );
    }
  }

  /** What a registry says about itself: its DID, its status list and its trust list. */
  async health(endpoint: RegistryEndpoint): Promise<RegistryHealth> {
    this.checkTransport(endpoint);
    const response = await this.get(`${endpoint.url}/health`, "application/json", "walk");
    if (response.status !== 200) {
      throw new PassportError(`${endpoint.url}/health answered ${response.status}`);
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(response.text) as Record<string, unknown>;
    } catch {
      throw new PassportError(`${endpoint.url}/health did not answer with JSON`);
    }
    if (typeof body.registry_did !== "string" || !isDidSeshat(body.registry_did)) {
      throw new PassportError(`${endpoint.url}/health did not name a registry DID`);
    }
    return {
      registry_did: body.registry_did,
      list_id: typeof body.list_id === "string" ? body.list_id : "",
      trust_list: typeof body.trust_list === "string" ? body.trust_list : null,
    };
  }

  /** The registry's card, verified against its own signature. */
  /**
   * The C1 credential a registry holds for another DID, from `GET /card/<did>`.
   *
   * This is what turns "reached the home registry" into "holds a card from a source the verifier
   * chose": without it every third-party layer stays peer-attested however far the walk got
   * (SECURITY-REVIEW-DOCS 17). A 404 means the registry does not hold that DID, which is not an
   * error - the layer is simply capped.
   */
  /**
   * The signed vouches a registry holds for a DID, from `GET /vouches/<did>`.
   *
   * The names alone are the registry's word: a registry, or anything in front of one, can answer
   * `attested_by: [...]` for a DID nobody ever vouched for and the verifier has no way to tell.
   * The vouch itself is a compact JWS, so it is returned and checked against the voucher's own key
   * (SECURITY-REVIEW-2 N1).
   */
  async vouchesFor(endpoint: RegistryEndpoint, did: string): Promise<{ voucher: string; vouch: string; strikes: number }[]> {
    this.checkTransport(endpoint);
    const response = await this.get(`${endpoint.url}/vouches/${encodeURIComponent(did)}`, "application/json", "vouches");
    if (response.status === 404) return [];
    if (response.status !== 200) throw new PassportError(`${endpoint.url}/vouches/<did> answered ${response.status}`);
    try {
      const body = JSON.parse(response.text) as { vouches?: unknown };
      if (!Array.isArray(body.vouches)) return [];
      return body.vouches
        .map((entry) => entry as { voucher?: unknown; vouch?: unknown; voucher_strikes?: unknown })
        .filter((entry): entry is { voucher: string; vouch: string; voucher_strikes?: unknown } =>
          typeof entry.voucher === "string" && typeof entry.vouch === "string",
        )
        .map((entry) => ({
          voucher: entry.voucher,
          vouch: entry.vouch,
          strikes: typeof entry.voucher_strikes === "number" ? entry.voucher_strikes : 0,
        }));
    } catch {
      throw new PassportError(`${endpoint.url}/vouches/<did> did not answer with JSON`);
    }
  }

  /** Whether this registry holds a registration record for a DID, from `GET /registry/<did>`. */
  async holdsRecord(endpoint: RegistryEndpoint, did: string): Promise<boolean> {
    this.checkTransport(endpoint);
    const response = await this.get(`${endpoint.url}/registry/${encodeURIComponent(did)}`, "application/json", "issuer_cards");
    if (response.status === 404) return false;
    if (response.status !== 200) throw new PassportError(`${endpoint.url}/registry/<did> answered ${response.status}`);
    return true;
  }

  /**
   * A DID's card from the registry that holds it, with the registry's own attestation of what that DID
   * is, when the registry publishes one.
   *
   * Both come from the one response: the card names the key, and the attestation - signed by the
   * registry - is the only thing that says the key holds the role a layer requires.
   */
  async issuerCard(endpoint: RegistryEndpoint, did: string): Promise<{ card: string; attestation: string | null } | null> {
    this.checkTransport(endpoint);
    const response = await this.get(`${endpoint.url}/card/${encodeURIComponent(did)}`, "application/json", "issuer_cards");
    if (response.status === 404) return null;
    if (response.status !== 200) {
      throw new PassportError(`${endpoint.url}/card/<did> answered ${response.status}`);
    }
    try {
      const body = JSON.parse(response.text) as { c1_credential?: unknown; attestation?: unknown };
      if (typeof body.c1_credential !== "string") return null;
      // The card has to be for the DID that was asked for: a registry answering with somebody else's
      // card would otherwise be accepted here and re-bound by luck further up (fifth pass).
      const verdict = await verifyRegistryCard(body.c1_credential, did);
      if (!verdict.valid) {
        throw new PassportError(`${endpoint.url}/card/<did> answered with a card that does not verify for ${did}: ${verdict.errors.join("; ")}`);
      }
      return {
        card: body.c1_credential,
        attestation: typeof body.attestation === "string" ? body.attestation : null,
      };
    } catch (error) {
      if (error instanceof PassportError) throw error;
      throw new PassportError(`${endpoint.url}/card/<did> did not answer with JSON`);
    }
  }

  /**
   * The registry's signed statement that a key belongs to one of its DIDs, or null when it holds none.
   *
   * A verifier that reached the home registry holds its card, which is the key this is checked against, so the walk
   * that established where the identity lives can also check whose key it is. Without this, an honest passport homed
   * at a reachable registry came back `valid-unchecked` - the binding was never asked for - and `valid` was false.
   * (SECURITY: F1, F5)
   */
  async binding(endpoint: RegistryEndpoint, did: string): Promise<string | null> {
    this.checkTransport(endpoint);
    const id = did.startsWith("did:seshat:") ? did.slice("did:seshat:".length) : null;
    if (id === null) return null;
    const response = await this.get(`${endpoint.url}/did/seshat/${id}/binding`, "application/json", "walk");
    if (response.status !== 200) return null;
    try {
      const body = JSON.parse(response.text) as { binding?: unknown };
      return typeof body.binding === "string" && body.binding !== "" ? body.binding : null;
    } catch {
      return null;
    }
  }

  async card(endpoint: RegistryEndpoint): Promise<RegistryCard> {
    this.checkTransport(endpoint);
    const response = await this.get(`${endpoint.url}/card`, "application/json", "walk");
    if (response.status !== 200) throw new PassportError(`${endpoint.url}/card answered ${response.status}`);
    return await readRegistryCard(endpoint, response.text);
  }

  /** The registry's trust list, verified against its card and checked against any serial already seen. */
  async trustList(endpoint: RegistryEndpoint, card?: RegistryCard): Promise<TrustListVerdict> {
    const [credential, ownCard] = await Promise.all([this.trustListCredential(endpoint), card ?? this.card(endpoint)]);
    if (credential === null) {
      return {
        valid: false,
        issuer: endpoint.did,
        id: null,
        serial: null,
        entries: [],
        errors: [`${endpoint.url}/trustlist holds no list`],
        issuedAt: null,
        expiresAt: null,
      };
    }
    return await this.verifyList(endpoint, credential, ownCard);
  }

  private async verifyList(endpoint: RegistryEndpoint, credential: string, ownCard: RegistryCard, shouldStop?: () => boolean): Promise<TrustListVerdict> {
    const latest = (): TrustListObservation | undefined => {
      const observed = this.seenTrustLists.get(endpoint.did);
      const legacy = this.seenSerials?.get(endpoint.did);
      return legacy !== undefined && (!observed || legacy > observed.serial) ? { serial: legacy, digest: null } : observed;
    };
    const prior = latest();
    const verdict = await verifyTrustListCredential({
      credential,
      issuerCard: ownCard.c1_credential,
      expectedIssuer: endpoint.did,
      ...(prior ? { lastSeenSerial: prior.serial, ...(prior.digest === null ? {} : { lastSeenDigest: prior.digest }) } : {}),
      now: this.now(),
      shouldStop,
    });
    checkDiscoveryDeadline(shouldStop);
    if (!verdict.valid || verdict.serial === null || verdict.digest === undefined) return verdict;
    const observed = { serial: verdict.serial, digest: verdict.digest };
    // A second lookup may have finished during signature verification. Compare and commit
    // synchronously against the current shared state, never the snapshot from before the await.
    const problem = trustListObservationProblem(observed, latest());
    if (problem !== null) {
      const { digest: _digest, ...result } = verdict;
      return { ...result, valid: false, entries: [], errors: [problem] };
    }
    this.seenTrustLists.set(endpoint.did, observed);
    this.seenSerials?.set(endpoint.did, observed.serial);
    return verdict;
  }

  private async trustListCredential(endpoint: RegistryEndpoint): Promise<string | null> {
    this.checkTransport(endpoint);
    const response = await this.get(
      `${endpoint.url}/trustlist`,
      "application/vc+jwt, text/plain, application/json",
      "walk",
    );
    if (response.status === 404) return null;
    if (response.status !== 200) throw new PassportError(`${endpoint.url}/trustlist answered ${response.status}`);
    const text = response.text.trim();
    return text === "" ? null : text;
  }

  /** A registration record as the registry publishes it, or null when it does not hold one. */
  async record(endpoint: RegistryEndpoint, did: string): Promise<Record<string, unknown> | null> {
    this.checkTransport(endpoint);
    const response = await this.get(
      `${endpoint.url}/registry/${encodeURIComponent(did)}`,
      "application/json",
      "walk",
    );
    if (response.status === 404) return null;
    if (response.status !== 200) throw new PassportError(`${endpoint.url}/registry/${did} answered ${response.status}`);
    try {
      return JSON.parse(response.text) as Record<string, unknown>;
    } catch {
      throw new PassportError(`${endpoint.url}/registry/${did} did not answer with JSON`);
    }
  }

  /** Resolve a DID at one registry, through the same resolver every other caller uses. */
  async resolveAt(endpoint: RegistryEndpoint, did: string): Promise<DidResolutionResult> {
    this.checkTransport(endpoint);
    const resolver = new SeshatResolver({
      sources: [
        new HttpDidSource(endpoint.url, {
          ...(this.onRequest !== null ? { onRequest: () => this.onRequest?.("walk") } : {}),
          ...(this.fetchOptions.ca !== undefined ? { ca: this.fetchOptions.ca } : {}),
          ...(this.fetchOptions.timeoutMs !== undefined ? { timeoutMs: this.fetchOptions.timeoutMs } : {}),
          ...(this.fetchOptions.signal !== undefined ? { signal: this.fetchOptions.signal } : {}),
        }),
      ],
    });
    return await resolver.resolve(did);
  }

  /**
   * Check all reachable registry identities, following only their verified trust lists. No
   * default transport: the discovery caller must supply its own origin and request policy.
   */
  async walkScope(read: DiscoveryScopeRead, maxRegistries: number, shouldStop?: () => boolean): Promise<DiscoveryScope> {
    if (!Number.isSafeInteger(maxRegistries) || maxRegistries < 1) {
      throw new PassportError("the discovery registry limit must be a positive integer");
    }
    type Node = { endpoint: RegistryEndpoint; path: RegistryEndpoint[]; allowance: number };
    type Registry = { url: string; card?: RegistryCard; cardFailed?: boolean; list?: TrustListVerdict | null };
    const directories = new Map<string, Registry>();
    const conflicts = new Set<string>();
    const errors = new Set<string>();
    let attempted = 0;
    let limitHit = false;
    let paths = new Map<string, RegistryEndpoint[]>();
    const checkpoint = () => checkDiscoveryDeadline(shouldStop);

    // A conflict may invalidate a path after it admitted a node or while the node is queued.
    // Rewalk the remaining graph with the same cached reads and budget. Tracking the best
    // allowance per DID *within a pass* keeps alternate paths without enumerating every route.
    try {
      for (;;) {
        checkpoint();
        const before = conflicts.size;
        const queue: Node[] = [];
        const offered = new Map<string, number>();
        paths = new Map<string, RegistryEndpoint[]>();
        const offer = (named: RegistryEndpoint, path: RegistryEndpoint[], allowance: number): void => {
          checkpoint();
          let url: string;
          try {
            const parsed = new URL(named.url);
            if (parsed.username || parsed.password || parsed.search || parsed.hash || /[?#]/.test(named.url)) {
              throw new PassportError("a discovery registry base URL cannot contain credentials, a query or a fragment");
            }
            url = parsed.href.replace(/\/+$/, "");
            this.checkTransport({ ...named, url });
          } catch (error) {
            errors.add(`${named.did}: ${error instanceof Error ? error.message : "invalid registry URL"}`);
            return;
          }
          const previous = directories.get(named.did);
          if (previous !== undefined && previous.url !== url) {
            errors.add(`${named.did}: conflicting registry endpoints in the configured scope`);
            conflicts.add(named.did);
            return;
          }
          if (path.some((parent) => parent.did === named.did) || conflicts.has(named.did)) return;
          if (previous === undefined) directories.set(named.did, { url });
          if (allowance <= (offered.get(named.did) ?? -1)) return;
          offered.set(named.did, allowance);
          const endpoint = { ...named, url };
          queue.push({ endpoint, path: [...path, endpoint], allowance });
        };

        for (const anchor of this.anchors) offer(anchor, [], this.maxChainDepth);
        for (let i = 0; i < queue.length; i++) {
          checkpoint();
          const node = queue[i] as Node;
          if (node.path.some((endpoint) => conflicts.has(endpoint.did))) continue;
          const registry = directories.get(node.endpoint.did) as Registry;
          if (registry.cardFailed) continue;
          if (registry.card === undefined) {
            if (attempted >= maxRegistries) {
              limitHit = true;
              continue;
            }
            attempted++;
            try {
              const response = await read({ ...node.endpoint }, "/card");
              checkpoint();
              if (response.status !== 200) throw new PassportError(`/card answered ${response.status}`);
              registry.card = await readRegistryCard(node.endpoint, response.text, true);
              checkpoint();
            } catch (error) {
              if (error instanceof DiscoveryDeadlineExceeded) throw error;
              checkpoint();
              registry.cardFailed = true;
              errors.add(`${node.endpoint.did}: ${error instanceof Error ? error.message : "could not read the registry card"}`);
              continue;
            }
          }
          if (!paths.has(node.endpoint.did)) paths.set(node.endpoint.did, node.path);
          if (node.allowance === 0) continue;
          if (registry.list === undefined) {
            try {
              const response = await read({ ...node.endpoint }, "/trustlist");
              checkpoint();
              if (response.status !== 200) throw new PassportError(`/trustlist answered ${response.status}`);
              registry.list = await this.verifyList(node.endpoint, response.text.trim(), registry.card, shouldStop);
              if (!registry.list.valid) throw new PassportError(registry.list.errors.join("; "));
            } catch (error) {
              if (error instanceof DiscoveryDeadlineExceeded) throw error;
              checkpoint();
              registry.list = null;
              errors.add(`${node.endpoint.did}: ${error instanceof Error ? error.message : "could not verify the trust list"}`);
            }
          }
          for (const entry of registry.list?.entries ?? []) {
            offer(entry, node.path, Math.min(node.allowance - 1, pathLengthAllowance(entry)));
          }
        }
        if (conflicts.size === before) {
          if (limitHit) errors.add("the discovery registry limit left reachable registries unchecked");
          return { paths: [...paths.values()], attempted, errors: [...errors] };
        }
      }
    } catch (error) {
      if (!(error instanceof DiscoveryDeadlineExceeded)) throw error;
      errors.add(error.message);
      return { paths: [...paths.values()].filter((path) => path.every((entry) => !conflicts.has(entry.did))), attempted, errors: [...errors] };
    }
  }

  /**
   * Find the registry that speaks for a DID, and the chain of trust lists that leads to it.
   *
   * The walk starts at this verifier's anchors and follows each anchor's signed trust list,
   * breadth first. It never asks a passport where to look, so a hostile passport cannot make a
   * verifier fetch anything: the only registries contacted are the ones a trusted registry
   * named, down to `maxChainDepth`. Each hop also spends the listing registry's
   * `max_path_length`, which is how a registry that vouches for one subordinate refuses to be
   * used as a bridge to whoever that subordinate vouches for.
   */
  async locate(did: string): Promise<LocatedRegistry> {
    const errors: string[] = [];
    const visited = new Set<string>();
    const queue: { endpoint: RegistryEndpoint; chain: RegistryEndpoint[]; allowance: number }[] =
      this.anchors.map((endpoint) => ({ endpoint, chain: [endpoint], allowance: this.maxChainDepth }));

    while (queue.length > 0) {
      const node = queue.shift();
      if (!node) break;
      if (visited.has(node.endpoint.did)) continue;
      visited.add(node.endpoint.did);

      if (node.endpoint.did === did) {
        // The transport rule applies to an anchor too: a verifier that requires TLS does not
        // accept a plain-http registry just because it was configured as one.
        try {
          this.checkTransport(node.endpoint);
        } catch (error) {
          errors.push(error instanceof Error ? error.message : "?");
          continue;
        }
        return { found: true, endpoint: node.endpoint, chain: node.chain, errors };
      }
      if (node.allowance <= 0) continue;

      let list: TrustListVerdict;
      try {
        list = await this.trustList(node.endpoint);
      } catch (error) {
        errors.push(`${node.endpoint.did}: ${error instanceof Error ? error.message : "?"}`);
        continue;
      }
      if (!list.valid) {
        errors.push(`${node.endpoint.did}: its trust list did not verify: ${list.errors.join("; ")}`);
        continue;
      }
      for (const entry of list.entries) {
        if (entry.did === did) {
          return { found: true, endpoint: entry, chain: [...node.chain, entry], errors };
        }
        if (visited.has(entry.did)) continue;
        if (node.allowance - 1 <= 0) continue;
        if (pathLengthAllowance(entry) <= 0) {
          errors.push(
            `${node.endpoint.did} vouches for ${entry.did} but allows it no path length, so a chain through it stops there`,
          );
          continue;
        }
        queue.push({ endpoint: entry, chain: [...node.chain, entry], allowance: Math.min(node.allowance - 1, pathLengthAllowance(entry)) });
      }
    }

    return { found: false, endpoint: null, chain: [], errors };
  }
}

// ---------------------------------------------------------------------------
// Federated verification
// ---------------------------------------------------------------------------

export interface FederatedVerifyOptions extends FederationFetchOptions {
  /** The registries this verifier trusts directly. */
  anchors: RegistryEndpoint[];
  /**
   * The whole verification's deadline, in milliseconds of real time. Default 10000.
   *
   * Per-hop timeouts do not bound a run with several hops, and a hop that accepts and never answers costs its full
   * timeout. This is the number an operator sets when a request must not hold a worker. (SECURITY: F8)
   */
  deadlineMs?: number;
  /**
   * Extra registries whose equivocation evidence this verifier accepts, on top of the anchors and
   * the chain it walks. A proof from anywhere else proves nothing (SECURITY-REVIEW-2 1).
   */
  trustedRegistries?: Set<string> | string[];
  maxChainDepth?: number;
  now?: Date;
  clockSkewSeconds?: number;
  /** Where status lists are fetched from. Defaults to HTTP, which is where a declared list lives. */
  statusLists?: StatusListFetcher | null;
  maxStatusListAgeSeconds?: number;
  /** Extra issuer cards, on top of the home registry's own. */
  issuerCards?: Record<string, string>;
  /**
   * The parties whose vouch this verifier accepts. A vouch from anyone else is evidence that
   * somebody spoke, not that anybody the verifier trusts did. Default: the registries the walk
   * reached, which is the set the verifier already chose by trusting an anchor.
   */
  acceptedVouchers?: Set<string> | string[];
  /**
   * Where each accepted voucher's card may be read, when the walk did not reach its registry.
   *
   * This is what makes a vouch from outside the federation checkable: the operator names the source
   * (`registry` DID and `url`), the verifier fetches the voucher's card from there and verifies it
   * like every other card, and a source that cannot be reached **fails closed** rather than leaving
   * the vouch quietly uncounted. A voucher with no entry here behaves exactly as it did before: its
   * vouch counts only if the walk itself fetched its card. Keyed by voucher DID.
   */
  acceptedVoucherSources?: Record<string, { registry: string; url: string }>;
  /** Keep this across verifications to catch a registry rolling its trust list back. */
  seenSerials?: Map<string, number>;
  /** Share or persist both the serial and digest of each verified trust list. */
  seenTrustLists?: Map<string, TrustListObservation>;
  /**
   * Equivocation evidence a monitor produced: two registries' signed logs, each covering a
   * registration of the same DID. A proof that verifies about this passport's subject makes the
   * passport fail, because a DID with two homes has no single answer to rely on.
   */
  equivocationProofs?: EquivocationProof[];
  /**
   * Origins a status list may be fetched from. Filled in with every registry the chain reached,
   * and used as the fetcher's allow-list: a passport's own URL is fetched only if it points at an
   * origin this walk actually reached. A caller may seed the set with origins it trusts, and may
   * not widen it beyond what the chain reaches by leaving it out.
   */
  statusListOrigins?: Set<string>;
}

export interface FederatedVerifyResult {
  valid: boolean;
  /** Whether an equivocation proof naming this DID was among the evidence, and how many were checked. */
  evidence: { checked: number; refused: boolean };
  /** The registry the passport names as the DID's home, and where it was found. */
  home_registry: string | null;
  home_url: string | null;
  /** Registry DIDs from an anchor to the home registry, inclusive. */
  chain: string[];
  checks: CheckResult[];
  errors: string[];
  /** The vouches that counted: which party vouched for which issuer, after checking the signature. */
  vouched: { issuer: string; voucher: string }[];
  /**
   * The registries this verification actually asked. A verifier consults the registries the walk
   * reached and nothing else, so an issuer homed at a registry off the walk is never asked about
   * itself: the verdict says which registries were asked rather than leaving a reader to assume
   * every party was consulted (SECURITY-REVIEW-2 F3).
   */
  registries_asked: string[];
  /** What this verification rested on: anchors, chain depth, voucher and attester sources, freshness. */
  policy: VerifyPolicy;
  /** Where each card this verification used came from: `caller`, `home-registry`, `walk`, or the DID of the registry that answered for a third party's card. */
  card_sources: Record<string, string>;
  /**
   * Every request this verification sent to a registry, by what it was for, so a caller can see the
   * work a passport bought. `total` is the sum of the four, and each request is counted where it is
   * sent: in `RegistryDirectory` for the walk, the issuer cards and the vouches, in the status-list
   * fetcher for the lists, and in the DID source for resolution. A redirect is a second request and
   * counts as one, because the count is taken per hop inside `httpRequest` rather than around the
   * call (seventh pass). It was one number that counted only the issuer loop, so a passport with no
   * third-party issuer reported 0 while the registries served 8 (sixth pass); named counters make
   * the next omission visible instead of invisible.
   *
   * Two limits, stated rather than implied. A caller that passes its own `options.statusLists`
   * leaves `status` at 0: the verifier cannot see inside a fetcher it did not build, and that
   * fetcher may not talk HTTP at all. The CLI never passes one, so this is a library-caller case.
   * And a registry that a request reached by a redirect is counted, but a request a *proxy* in front
   * of a registry forwards is not: the count is what this verifier sent, not what the network did
   * with it.
   */
  requests: RegistryRequestCounts;
  offline: VerifyResult;
  registry: {
    subject_registered_at_home: boolean;
    credentials_match: boolean;
    deactivated: boolean;
    revoked: boolean;
    /** The home registry reports that somebody else has claimed this DID and been refused. */
    contested: boolean;
    status_list: string | null;
  } | null;
}

/** Requests a verification made to registries, by what they were for. */
export interface RegistryRequestCounts {
  /** The chain walk: health, trust lists, registry cards and the records read on the way to the home. */
  walk: number;
  /** Finding a third party's card: the record check and the card fetch. */
  issuer_cards: number;
  /** Asking a registry what it vouched for. */
  vouches: number;
  /** Reading a status list. */
  status: number;
  /** The sum of the four. */
  total: number;
}

/** What a request to a registry was for, from the verifier's side. */
export type RegistryRequestPurpose = "walk" | "issuer_cards" | "vouches";

/** The status entry the passport's own C1 credential declares, if any. */
export function declaredStatusEntry(passport: PassportEnvelope): CredentialStatus | null {
  const credential = passport.credentials.C1_core_identity;
  if (typeof credential !== "string") return null;
  try {
    return (decodeLayerCredential(credential).credentialStatus as CredentialStatus | undefined) ?? null;
  } catch {
    return null;
  }
}

/** The home registry a passport's own C1 credential names, signed by the subject. */
export function signedHomeRegistry(passport: PassportEnvelope): string | null {
  const credential = passport.credentials.C1_core_identity;
  if (typeof credential !== "string") return null;
  try {
    const decoded = decodeLayerCredential(credential);
    const home = (decoded.seshat as { home_registry?: unknown }).home_registry;
    return typeof home === "string" ? home : null;
  } catch {
    return null;
  }
}

/**
 * Verify a passport the way a stranger has to: offline first, then against the registry that
 * speaks for its DID, reached through a chain of trust lists the verifier accepts.
 *
 * The offline verdict is not softened by the federation checks, and the federation checks are
 * not softened by it: a passport needs both, and each failure is reported separately.
 */
/**
 * Verify against the federated chain, within one deadline for the whole thing.
 *
 * A per-hop timeout bounds one request; it does not bound a verification. Five hops at five seconds each is twenty-five
 * seconds of a worker for one unauthenticated request, and a registry whose socket accepts and never answers is
 * enough to produce it. The deadline here is over the whole run, in real time, and it is the caller's to set.
 * (SECURITY: F8)
 */
export async function verifyFederatedPassport(
  passport: PassportEnvelope,
  options: FederatedVerifyOptions,
): Promise<FederatedVerifyResult> {
  const deadlineMs = options.deadlineMs ?? DEFAULT_FEDERATED_DEADLINE_MS;
  // One controller for the whole run: the timer aborts it, every request carries its signal, and the run's own
  // completion aborts it too so nothing keeps running after the answer is given. Without this the deadline stopped
  // the waiting and left the work: the slot freed while the sockets and the CPU stayed busy. (SECURITY: F8)
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new PassportError(`verification did not finish within ${deadlineMs}ms: the registries it had to reach did not answer in time`));
    }, deadlineMs);
    timer.unref?.();
  });
  try {
    return await Promise.race([runFederatedVerification(passport, { ...options, signal: controller.signal }), expired]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    controller.abort();
  }
}

/**
 * How long a federated verification may take in real time before it gives up. (F8)
 *
 * Ten seconds, not five: a legitimate walk of several hops against registries on a real network has to fit, and a
 * deadline that refuses honest passports is a different bug from the one this closes. Ten bounds the attack at ten
 * seconds for one request instead of the twenty-five it took, and the operator sets it to what their network needs.
 */
export const DEFAULT_FEDERATED_DEADLINE_MS = 10_000;

async function runFederatedVerification(
  passport: PassportEnvelope,
  options: FederatedVerifyOptions,
): Promise<FederatedVerifyResult> {
  const now = options.now ?? new Date();
  // Every origin a status list may be read from, filled by the chain walk below and handed to the
  // HTTP fetcher. A caller's set is used and extended, never replaced: the chain is the only place
  // a trusted URL comes from.
  const listOrigins = options.statusListOrigins ?? new Set<string>();
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(detail);
  };
  const skip = (id: string, detail: string) => checks.push({ id, status: "skipped", detail });

  // One ledger for the whole verification, written where each request is made: the directory for the
  // walk, the issuer cards and the vouches, the status fetcher for the lists. The old single number
  // was the issuer loop's own budget arithmetic, which is why it could be exact and still wrong.
  const counts = { walk: 0, issuer_cards: 0, vouches: 0, status: 0 };
  const directory = new RegistryDirectory({
    anchors: options.anchors,
    onRequest: (purpose) => {
      counts[purpose] += 1;
    },
    ...(options.maxChainDepth !== undefined ? { maxChainDepth: options.maxChainDepth } : {}),
    // A hop may not outlive the run that contains it.
    timeoutMs: Math.min(options.timeoutMs ?? 5000, options.deadlineMs ?? DEFAULT_FEDERATED_DEADLINE_MS),
    // The run's own cancellation, carried into every request the walk makes. Without it the deadline refused the
    // verdict and the walk kept going: a verification that ended while its sockets did not. (SECURITY: F8)
    ...(options.signal !== undefined ? { signal: options.signal } : {}),
    ...(options.ca !== undefined ? { ca: options.ca } : {}),
    ...(options.requireHttps ? { requireHttps: true } : {}),
    ...(options.seenSerials ? { seenSerials: options.seenSerials } : {}),
    ...(options.seenTrustLists ? { seenTrustLists: options.seenTrustLists } : {}),
    now: () => now,
  });

  const subjectDid = (() => {
    const credential = passport.credentials.C1_core_identity;
    if (typeof credential !== "string") return "";
    try {
      return decodeLayerCredential(credential).sub;
    } catch {
      return "";
    }
  })();

  const declaredHome = passport.passport_meta?.issuing_registry ?? null;
  const signedHome = signedHomeRegistry(passport);
  let home: string | null = null;
  let homeUrl: string | null = null;
  let chain: string[] = [];
  /** The registries the walk actually reached: the endpoints behind `chain` and the home. */
  const reachedEndpoints: RegistryEndpoint[] = [];
  let homeCard: RegistryCard | null = null;
  let health: RegistryHealth | null = null;
  let record: Record<string, unknown> | null = null;

  // 1. The passport has to name its home, and the claim has to be the one its C1 signed.
  if (declaredHome === null) {
    fail(
      "home-registry",
      "the passport names no home registry, so no registry speaks for this DID: it is a single-registry passport and cannot be checked against a chain",
    );
  } else if (!isDidSeshat(declaredHome)) {
    fail("home-registry", `the passport's home registry ${JSON.stringify(declaredHome)} is not a did:seshat identifier`);
  } else if (signedHome !== declaredHome) {
    fail(
      "home-registry",
      `passport_meta names ${declaredHome} as the home registry, but the passport's own C1 credential names ${signedHome ?? "none"}`,
    );
  } else {
    home = declaredHome;
    pass("home-registry", `home registry ${home}, named by the passport and signed by its own C1`);
  }

  // 2. Reach it through a chain of trust lists this verifier accepts.
  if (home !== null) {
    const located = await directory.locate(home);
    if (!located.found || !located.endpoint) {
      const why = located.errors.length > 0 ? ` (${located.errors.join("; ")})` : "";
      fail(
        "registry-chain",
        `no trust list this verifier accepts names ${home}${why}: it is not one of the verifier's registries and no registry on the chain vouches for it`,
      );
    } else {
      homeUrl = located.endpoint.url;
      chain = located.chain.map((entry) => entry.did);
      // Every registry this walk actually reached is an origin a status list may be read from,
      // and nothing else is: the chain is the only place a trusted URL comes from.
      for (const entry of [...located.chain, located.endpoint]) {
        reachedEndpoints.push(entry);
        try {
          listOrigins.add(new URL(entry.url).origin);
        } catch {
          // A registry URL that is not a URL was already refused by the chain check.
        }
      }
      pass(
        "registry-chain",
        `chain ${chain.map((did) => shortDid(did)).join(" → ")}: ${shortDid(home)} is accepted by ${shortDid(chain[0] as string)}`,
      );
    }
  } else {
    skip("registry-chain", "no home registry to reach");
  }

  // 3. The registry at that URL has to be the registry that was named.
  if (home !== null && homeUrl !== null) {
    try {
      const endpoint = registryEndpoint(home, homeUrl);
      health = await directory.health(endpoint);
      if (health.registry_did !== home) {
        fail(
          "home-registry-identity",
          `${homeUrl} answers as ${health.registry_did}, not ${home}: the URL and the registry DID do not match`,
        );
      } else {
        homeCard = await directory.card(endpoint);
        pass("home-registry-identity", `${shortDid(home)} answers at ${homeUrl} and its card verifies`);
      }
    } catch (error) {
      fail("home-registry-identity", error instanceof Error ? error.message : "the home registry could not be reached");
    }
  } else {
    skip("home-registry-identity", "the home registry was not reached");
  }

  // 4. The DID resolves at its home, and the document it gets there names the same home.
  if (home !== null && homeUrl !== null) {
    const endpoint = registryEndpoint(home, homeUrl);
    let resolved: DidResolutionResult | null = null;
    try {
      resolved = await directory.resolveAt(endpoint, subjectDid);
    } catch (error) {
      fail("home-resolution", error instanceof Error ? error.message : "resolution at the home registry failed");
    }
    if (resolved) {
      if (!resolved.didDocument) {
        fail(
          "home-resolution",
          `${shortDid(home)} does not host ${shortDid(subjectDid)}: ${resolved.didResolutionMetadata.error ?? "no document"} — ${resolved.didResolutionMetadata.errorMessage ?? ""}`.trim(),
        );
      } else if (resolved.didDocument.seshat?.home_registry !== home) {
        fail(
          "home-resolution",
          `the document served at ${shortDid(home)} names ${resolved.didDocument.seshat?.home_registry ?? "no home registry"}, not ${shortDid(home)}`,
        );
      } else if (resolved.didDocumentMetadata.deactivated) {
        fail("home-resolution", `${shortDid(home)} reports ${shortDid(subjectDid)} as deactivated`);
      } else {
        pass("home-resolution", `${shortDid(subjectDid)} resolves at ${shortDid(home)}, and its document names that registry as its home`);
      }
    }
  } else {
    skip("home-resolution", "the home registry was not reached");
  }

  // 5. The home registry holds *this* passport, not merely a record for the DID.
  if (home !== null && homeUrl !== null && subjectDid !== "") {
    const endpoint = registryEndpoint(home, homeUrl);
    try {
      record = await directory.record(endpoint, subjectDid);
    } catch (error) {
      fail("home-binding", error instanceof Error ? error.message : "the home registry's record could not be read");
    }
    if (record === null) {
      fail("home-binding", `the home registry ${shortDid(home)} holds no registration record for this DID`);
    } else {
      const registeredHash = typeof record.credentials_hash === "string" ? record.credentials_hash : "";
      const presentedHash = credentialsHash(passport);
      if (record.deactivated === true) {
        fail(
          "home-binding",
          `${shortDid(subjectDid)} is deactivated at its home registry (${String(record.deactivated_reason ?? "no reason given")})`,
        );
      } else if (record.revoked === true) {
        fail(
          "home-binding",
          `${shortDid(subjectDid)} is revoked at its home registry (${String(record.revoked_reason ?? "no reason given")})`,
        );
      } else if (registeredHash === "") {
        fail("home-binding", `the record at ${shortDid(home)} was written before passports were bound, so it does not say which passport it is for`);
      } else if (registeredHash !== presentedHash) {
        fail(
          "home-binding",
          `the passport presented is not the one registered at ${shortDid(home)}: register this passport at its home, or present the registered one`,
        );
      } else {
        pass("home-binding", `${shortDid(home)} holds this exact passport for ${shortDid(subjectDid)}`);
      }
    }
  } else {
    skip("home-binding", "the home registry was not reached");
  }

  // 6. Revocation needs no propagation: the list the passport declares is the home's own.
  const declaredStatus = declaredStatusEntry(passport);
  if (home === null || health === null) {
    skip("status-home", "the home registry was not reached");
  } else if (!declaredStatus) {
    fail(
      "status-home",
      "the passport declares no status entry, so its home registry cannot take this DID out of circulation and no verifier has a reason to look",
    );
  } else if (health.list_id === "") {
    fail("status-home", `${shortDid(home)} did not publish a status list identifier`);
  } else if (declaredStatus.statusListCredential !== health.list_id) {
    fail(
      "status-home",
      `the passport's status entry names ${declaredStatus.statusListCredential}, but ${shortDid(home)} publishes ${health.list_id}: a revocation recorded at the home would never be seen`,
    );
  } else {
    pass(
      "status-home",
      `status is read from the home registry's own list at ${health.list_id}, so a revocation there needs no propagation`,
    );
  }

  // 7. Equivocation evidence, if the verifier was handed any: two signed logs that both claim
  // this DID are two homes, and a passport with two homes cannot be relied on.
  const evidence = await checkEquivocationEvidence({
    subjectDid,
    proofs: options.equivocationProofs ?? [],
    // The DID's card, from the registry on the walk that speaks for it. A claim whose registration
    // was not authorised by a key in this card is a registry's word, not the DID's.
    // The card this verifier holds for the DID, from the home the walk located - not from the home
    // a claim names, because the claim is the thing being doubted. A registration authorised by a
    // key in this card was authorised by the DID; one signed with a card its own registry minted was
    // not, whatever the claim says.
    didCardFor: async () => {
      if (homeUrl === null || home === null) return null;
      try {
        return (await directory.issuerCard(registryEndpoint(home, homeUrl), subjectDid))?.card ?? null;
      } catch {
        return null;
      }
    },
    // The registries this verifier walked are the only ones whose claims it will fetch: a proof
    // naming an address elsewhere is refused without a request being made.
    registryOrigins: new Map((options.anchors ?? []).map((anchor) => [anchor.did, anchor.url] as [string, string])),
    trustedRegistries: new Set([
      ...(options.anchors ?? []).map((anchor) => anchor.did),
      ...chain,
      ...(options.trustedRegistries ?? []),
    ]),
    ...(options.ca !== undefined ? { ca: options.ca } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    now,
  });
  checks.push(...evidence.checks);

  // The offline verdict, with the home registry's card so its status list signature resolves.
  //
  // The fetcher is bounded by the origins the chain walk reached. Before this, `allowOrigins` was
  // never passed here, so the allow-list was inert on every path except the registry's own: a
  // passport chose what the verifier fetched, which is a request-forgery primitive aimed at
  // whatever the verifier can reach (SECURITY-REVIEW-PRIVACY-DOS 2).
  // One entry per registry. `reachedEndpoints` already ends with the home (the walk appends the
  // endpoint it located), and pushing it again asked every issuer twice and reported one registry too
  // many in `registries_asked` (SECURITY-REVIEW-2, third pass).
  const reached: RegistryEndpoint[] = [];
  for (const endpoint of reachedEndpoints) {
    if (!reached.some((seen) => seen.did === endpoint.did)) reached.push(endpoint);
  }
  if (home !== null && homeUrl !== null && !reached.some((endpoint) => endpoint.did === home)) {
    reached.push(registryEndpoint(home, homeUrl));
  }

  const cards: Record<string, string> = { ...(options.issuerCards ?? {}) };
  if (homeCard) cards[homeCard.did] = homeCard.c1_credential;
  // Every registry the walk reached, with the card the walk verified for it. These were fetched and
  // thrown away except the home's, so the party the verifier itself chose could not vouch: the
  // anchor's own vouch was skipped because `cards[anchorDid]` was undefined (fourth pass, Q1).
  const cardSources: Record<string, string> = {};
  for (const did of Object.keys(options.issuerCards ?? {})) cardSources[did] = "caller";
  if (homeCard) cardSources[homeCard.did] = "home-registry";
  for (const endpoint of reached) {
    if (cards[endpoint.did] !== undefined) continue;
    try {
      const card = await directory.card(endpoint);
      cards[endpoint.did] = card.c1_credential;
      cardSources[endpoint.did] = "walk";
    } catch {
      // A registry that cannot answer for its own card vouches for nothing.
    }
  }

  // Every registry the walk actually reached is a source this verifier chose, and each one is asked
  // for the card of every third-party issuer in the passport. Asking only the subject's home left an
  // issuer homed elsewhere with its card unrequested, which made "three separate parties" mean "one
  // registry holding all four DIDs" (INTEROP review 3, F3).
  const fetchedCards: Record<string, string> = {};
  /** The registry's attestation of each issuer's role, from the same response the card came in. */
  const fetchedAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  const issuers = new Set<string>();
  // Only the seven layers a passport has, never every key in the object. A passport carrying forty
  // junk credentials made this loop fetch a card and a vouch per junk entry per registry - 130
  // requests in 188ms for a passport the shell check then rejected - which turns a verifier into an
  // amplifier aimed at third-party registries (SECURITY-REVIEW-2 N2). The layer count is the bound.
  for (const key of LAYER_KEYS) {
    const credential = passport.credentials[key];
    if (typeof credential !== "string") continue;
    try {
      const iss = decodeLayerCredential(credential).iss;
      if (typeof iss === "string" && iss !== subjectDid) issuers.add(iss);
    } catch {
      // A credential this verifier cannot read is reported by the offline verdict, not here.
    }
  }
  // A hard ceiling on the lookups that follow, whatever the passport and the chain claim: at most
  // one card lookup and one vouch lookup per issuer per registry, and no issuer outside the seven.
  // A ceiling, not the report: what the verification cost is counted where each request is made
  // (`counts`, above). This stays because the ceiling is what bounds a hostile passport, and it has
  // to be spent by the same requests the ledger counts.
  const requestBudget = {
    left: (issuers.size + 1) * Math.max(1, reached.length) * 2,
  };
  for (const issuer of issuers) {
    if (cards[issuer] !== undefined) continue;
    for (const endpoint of reached) {
      if (requestBudget.left <= 0) break;
      requestBudget.left -= 1;
      try {
        // Only a registry that holds a record for this DID may answer for its card (fourth pass, Q2).
        // Both requests are charged: the count this returns is meant to be the work a passport bought,
        // and charging one of two made it read about half the truth (fifth pass, R3).
        if (!(await directory.holdsRecord(endpoint, issuer))) continue;
        if (requestBudget.left <= 0) break;
        requestBudget.left -= 1;
        const found = await directory.issuerCard(endpoint, issuer);
        if (found !== null) {
          fetchedCards[issuer] = found.card;
          cardSources[issuer] = endpoint.did;
          if (found.attestation !== null && cards[endpoint.did] !== undefined) {
            fetchedAttestations[issuer] = { attestation: found.attestation, registryCard: cards[endpoint.did] as string };
          }
          break;
        }
      } catch {
        // One registry that cannot answer does not stop the next from being asked.
      }
    }
  }
  for (const [did, card] of Object.entries(fetchedCards)) cards[did] = card;
  // A card the passport shipped has no source of its own, and an absence is not a label: it is the
  // case the whole "where did this card come from" question exists for (fifth pass).
  for (const did of Object.keys(passport.issuers ?? {})) {
    if (cardSources[did] === undefined) cardSources[did] = "passport";
  }

  // Strong means the parties that attested C2, C3 and C4 are parties somebody vouched for, not
  // merely DIDs a registry has heard of (ADR 0004). A registry's own `/verify` has the vouch book in
  // front of it; a federated verifier has to ask, and what it asks for is the vouch itself.
  //
  // The names a registry returns are not evidence: anything answering for that URL can name a party
  // that never vouched, and a verifier that trusted the list came back strong on a passport with no
  // vouches in existence (SECURITY-REVIEW-2 N1). So each vouch is verified against the voucher's own
  // card - the card the same registry holds for that voucher - and it only counts when the voucher
  // is a party this verifier accepts.
  const anchorDids = (Array.isArray(options.anchors) ? options.anchors : [options.anchors])
    .map((anchor) => anchor.did)
    .filter((did): did is string => typeof did === "string");
  // Default-deny unless the successful trust walk reached the voucher. Holding an issuer card
  // does not add its DID to that default set. A caller may explicitly supply its own voucher set.
  const acceptedVouchers = new Set<string>(options.acceptedVouchers ?? reached.map((endpoint) => endpoint.did));
  // A voucher the operator named a source for, whose card the walk did not fetch, is read from that
  // source here - and a source that cannot be reached is a failure rather than a silent absence, so
  // an operator can tell "not counted" from "could not check". With no sources configured this block
  // does nothing at all: no request, no state, no difference in the answer.
  const voucherFailures: { voucher: string; registry: string; url: string; reason: string }[] = [];
  const failedVouchers = new Set<string>();
  for (const [voucher, source] of Object.entries(options.acceptedVoucherSources ?? {})) {
    if (cards[voucher] !== undefined) continue;
    if (!acceptedVouchers.has(voucher)) continue;
    const note = (reason: string) => {
      voucherFailures.push({ voucher, registry: source.registry, url: source.url, reason });
      failedVouchers.add(voucher);
    };
    if (!isDidSeshat(source.registry)) {
      note("the configured source is not a did:seshat registry identifier");
      continue;
    }
    try {
      const endpoint: RegistryEndpoint = registryEndpoint(source.registry, source.url);
      const found = await directory.issuerCard(endpoint, voucher);
      if (found === null) {
        note(`${source.url} holds no card for this DID`);
        continue;
      }
      cards[voucher] = found.card;
      cardSources[voucher] = source.registry;
    } catch (error) {
      note(error instanceof Error ? error.message : "the source could not be read");
    }
  }
  const attestedIssuers = new Set<string>();
  const vouched: { issuer: string; voucher: string }[] = [];
  for (const issuer of issuers) {
    for (const endpoint of reached) {
      if (requestBudget.left <= 0) break;
      requestBudget.left -= 1;
      let vouches: { voucher: string; vouch: string; strikes: number }[];
      try {
        vouches = await directory.vouchesFor(endpoint, issuer);
      } catch {
        // A registry that does not answer for a DID vouches for nothing about it.
        continue;
      }
      for (const entry of vouches) {
        if (!acceptedVouchers.has(entry.voucher)) continue;
        // A struck voucher vouches for nobody: its subject was later revoked or deactivated, and the
        // registry says so in the same answer.
        if (entry.strikes > 0) continue;
        // The card has to be one this verifier holds from its own walk, never one fetched from the
        // registry that served the vouch: a registry the anchor lists could otherwise mint a card for
        // an anchor's DID and a vouch claiming to be that anchor, and the verifier would check the
        // vouch against the forger's own card (SECURITY-REVIEW-2 N1, third pass).
        const voucherCard = cards[entry.voucher];
        if (voucherCard === undefined) continue;
        const verdict = await verifyIssuerVouch({ vouch: entry.vouch, voucherCard });
        if (!verdict.valid || verdict.subject !== issuer || verdict.voucher !== entry.voucher) continue;
        attestedIssuers.add(issuer);
        vouched.push({ issuer, voucher: entry.voucher });
        break;
      }
      if (attestedIssuers.has(issuer)) break;
    }
  }
  if (issuers.size > 0) {
    checks.push({
      id: "vouches",
      // Not `fail`: a registry that answers with names it cannot back must not be able to make an
      // honest passport invalid. What it cannot do is make it strong.
      // A voucher whose configured source could not be reached fails closed: the verifier was told to
      // check it and could not, which is not the same as a voucher nobody named. The detail names both
      // the voucher and the registry so an operator can tell the two apart without reading a log.
      status: voucherFailures.length > 0 ? "fail" : vouched.length > 0 ? "pass" : "skipped",
      detail:
        voucherFailures.length > 0
          ? `could not check ${voucherFailures.map((entry) => `${entry.voucher} at ${entry.registry} (${entry.url}): ${entry.reason}`).join("; ")}`
          : vouched.length > 0
            ? vouched.map((entry) => `${entry.voucher} vouched for ${entry.issuer}`).join("; ")
            : `no vouch this verifier accepts could be checked for ${[...issuers].join(", ")}: a vouch counts only when its signature verifies against the voucher's own key and the verifier accepts the voucher`,
    });
  }

  if (voucherFailures.length > 0) {
    errors.push(
      `vouches: ${voucherFailures.map((entry) => `${entry.voucher} at ${entry.registry}: ${entry.reason}`).join("; ")}`,
    );
  }

  const enriched: PassportEnvelope = { ...passport, issuers: { ...(passport.issuers ?? {}), ...cards } };
  // The home registry's card is the key a binding is checked against, and the home registry is where the binding is
  // published. Both are in hand by the time the walk ends, so the walk answers "whose key is this" as well as "where
  // does this identity live" - a passport the walk reached its home for is not left unchecked about its key.
  const homeEndpoint =
    home !== null && homeUrl !== null ? registryEndpoint(home, homeUrl) : null;
  const bindingOptions =
    homeCard !== null && homeEndpoint !== null
      ? {
          registryBindingKeysFromCard: true as const,
          registryCards: { [homeCard.did]: homeCard.c1_credential },
          registryBindingFetcher: async (input: { did: string; homeRegistry: string }): Promise<string | null> =>
            input.homeRegistry === homeEndpoint.did ? await directory.binding(homeEndpoint, input.did) : null,
        }
      : {};
  const offline = await verifyPassport(enriched, {
    ...bindingOptions,
    statusLists:
      options.statusLists === undefined
        ? new HttpStatusListFetcher({
            allowOrigins: listOrigins,
            onRequest: () => {
              counts.status += 1;
            },
            ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
            ...(options.ca !== undefined ? { ca: options.ca } : {}),
          })
        : options.statusLists,
    now,
    // Every card here came from a registry the walk reached or from the caller, which is a source
    // the verifier chose - including the home registry's own card, which it fetched and whose DID it
    // checked against `/health`. Leaving the home card out capped the most natural arrangement, a
    // home that signs C4, at peer-attested and printed a line about the passport shipping it
    // (INTEROP review 3, F2).
    ...(Object.keys(cards).length > 0
      ? { trustedCards: cards, trustedCardSource: "registry-record" as const }
      : {}),
    // A card names a key; the registry's attestation, fetched with it, is what says the key holds the
    // role the layer requires (SPEC §18.3).
    ...(Object.keys(fetchedAttestations).length > 0 ? { roleAttestations: fetchedAttestations } : {}),
    // Always passed, even when empty: "strong" is a claim that somebody vouched for the parties
    // that attested, and a verifier that cannot check it must not award it (ADR 0004, INTEROP
    // review 3 F1).
    attestedIssuers,
    ...(options.clockSkewSeconds !== undefined ? { clockSkewSeconds: options.clockSkewSeconds } : {}),
    ...(options.maxStatusListAgeSeconds !== undefined
      ? { maxStatusListAgeSeconds: options.maxStatusListAgeSeconds }
      : {}),
  });

  const valid = offline.valid && !evidence.refused && !checks.some((check) => check.status === "fail");
  return {
    valid,
    evidence: { checked: options.equivocationProofs?.length ?? 0, refused: evidence.refused },
    home_registry: home,
    home_url: homeUrl,
    chain,
    checks,
    errors,
    vouched,
    registries_asked: reached.map((endpoint) => endpoint.did),
    card_sources: cardSources,
    // What the verification rested on, on this path: the anchors the verifier chose, how far it let
    // the walk go, and where the voucher set came from. The voucher default is the registries the
    // walk reached, so the set that judges vouchers is derived from the walk it judges - a fact the
    // verdict reports rather than one it hides (twelfth pass).
    policy: {
      ...offline.policy,
      anchors: anchorDids,
      // The effective depth, not the flag: an operator reading "none" for a walk that was bounded by
      // the default would be reading the wrong number.
      chain_depth_allowed: options.maxChainDepth ?? DEFAULT_MAX_CHAIN_DEPTH,
      accepted_vouchers: {
        source: options.acceptedVouchers === undefined ? "walk-reached" : "caller",
        set: [...acceptedVouchers],
      },
      accepted_attesters: offline.policy.accepted_attesters,
      trusted_card_source: offline.policy.trusted_card_source,
    },
    requests: {
      ...counts,
      total: counts.walk + counts.issuer_cards + counts.vouches + counts.status,
    },
    offline,
    registry:
      record === null
        ? null
        : {
            subject_registered_at_home: true,
            contested: record.contested === true,
            credentials_match:
              typeof record.credentials_hash === "string" && record.credentials_hash === credentialsHash(passport),
            deactivated: record.deactivated === true,
            revoked: record.revoked === true,
            status_list: health?.list_id ?? null,
          },
  };
}

function shortDid(did: string): string {
  return did.length > 26 ? `${did.slice(0, 17)}…${did.slice(-6)}` : did;
}
