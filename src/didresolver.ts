// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The did:seshat resolver (Seshat v0.4).
 *
 * A DID document says which keys belong to an identifier right now, and which ones belonged
 * to it before a rotation. docs/DID-METHOD-SESHAT.md is the normative method specification;
 * this module implements it.
 *
 * The one thing to understand before reading the code: a did:seshat identifier is derived
 * from entropy, not from a public key, so **the document cannot be recomputed from the
 * identifier**. Resolution therefore needs a source: a file, an HTTPS well-known endpoint,
 * or the registry. What the source returns is not trusted on its own: every document must
 * carry a proof signed by the assertion key it lists, and a document whose proof fails is
 * rejected rather than used. That proves the document came from the holder of that key; it
 * does not prove the key belongs to the DID, which is what the registry adds in Phase 5.
 */

import { CompactSign, compactVerify } from "jose";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, keyIdFor, publicJwkFromMultibase } from "./didseshat.js";
import { archiveIndex, currentKey } from "./identity.js";
import { signingKey } from "./keys.js";
import { httpRequest, type HttpTransport } from "./http.js";
import { PassportError } from "./issue.js";
import type { AgentKeyPair, C1CoreIdentity, IsoDateTime, KeyRecord } from "./types.js";

/** JSON-LD contexts a did:seshat document carries. Verifiers MUST NOT dereference them. */
export const DID_CONTEXTS = [
  "https://www.w3.org/ns/did/v1",
  "https://w3id.org/security/suites/ed25519-2020/v1",
  "https://w3id.org/security/suites/x25519-2020/v1",
] as const;

/** The DID method name this module resolves. */
export const DID_METHOD = "seshat";

/** A did:seshat identifier's method-specific part: 64 lowercase hex characters. */
export const METHOD_SPECIFIC_ID = /^[0-9a-f]{64}$/;

export interface DidVerificationMethod {
  id: string;
  type: "Ed25519VerificationKey2020" | "X25519KeyAgreementKey2020";
  controller: string;
  publicKeyMultibase: string;
}

/**
 * A service endpoint in a DID document (DID Core `service`).
 *
 * Optional, and never required by this method: a Seshat DID document that carries none is complete.
 * It exists so a document can name the endpoints other ecosystems expect to find, and it is covered
 * by the document proof like every other member, so a service entry cannot be added to a document
 * after its subject signed it.
 */
export interface DidService {
  /** `<did>#<fragment>`, and the fragment is unique within the document. */
  id: string;
  type: string | string[];
  serviceEndpoint: string | Record<string, unknown> | string[];
}

/**
 * Problems with a document's `service` member. Empty means absent or well formed.
 *
 * The rules are the ones a consumer will rely on: an id that names another DID, a duplicate
 * fragment, an empty type, or an endpoint that is not a string, an object or a list of strings.
 */
export function validateServices(value: unknown, did: string, keyIds: readonly string[] = []): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) return ["service must be an array"];
  const issues: string[] = [];
  const seen = new Set<string>(keyIds);
  value.forEach((entry, index) => {
    const where = `service[${index}]`;
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      issues.push(`${where} must be an object`);
      return;
    }
    const service = entry as Record<string, unknown>;
    if (typeof service.id !== "string" || !service.id.startsWith(`${did}#`)) {
      issues.push(`${where}.id must be ${did}#<fragment>, a service of this DID`);
    } else {
      const fragment = service.id.slice(did.length + 1);
      if (!/^[A-Za-z0-9._-]+$/.test(fragment)) issues.push(`${where}.id fragment must be letters, digits, dot, dash or underscore`);
      if (seen.has(service.id)) issues.push(`${where}.id ${JSON.stringify(service.id)} is used twice in this document`);
      seen.add(service.id);
    }
    const type = service.type;
    const types = Array.isArray(type) ? type : [type];
    if (types.length === 0 || types.some((entry) => typeof entry !== "string" || entry.length === 0)) {
      issues.push(`${where}.type must be a non-empty string or a non-empty array of them`);
    }
    const endpoint = service.serviceEndpoint;
    const endpointOk =
      (typeof endpoint === "string" && endpoint.length > 0) ||
      (Array.isArray(endpoint) && endpoint.length > 0 && endpoint.every((item) => typeof item === "string" && item.length > 0)) ||
      (endpoint !== null && typeof endpoint === "object" && !Array.isArray(endpoint));
    if (!endpointOk) issues.push(`${where}.serviceEndpoint must be a non-empty string, an object, or a list of strings`);
    for (const key of Object.keys(service)) {
      if (!["id", "type", "serviceEndpoint"].includes(key)) issues.push(`${where}.${key} is not a member of a service entry`);
    }
  });
  return issues;
}

/**
 * The proof a document carries. `JsonWebSignature2020` over the canonical document with the
 * `proof` member removed, so the signature covers everything else including the key list.
 */
export interface DidDocumentProof {
  type: "JsonWebSignature2020";
  created: IsoDateTime;
  proofPurpose: "assertionMethod";
  verificationMethod: string;
  jws: string;
}

export interface DidDocument {
  "@context": string[];
  id: string;
  controller: string[];
  alsoKnownAs?: string[];
  verificationMethod: DidVerificationMethod[];
  authentication: string[];
  assertionMethod: string[];
  keyAgreement: string[];
  service?: DidService[];
  /** Seshat extension: what the passport says about this agent, for readers that want it. */
  seshat?: {
    creator_did: string | null;
    agent_name?: string;
    agent_version?: string;
    /** Every key id in the archive, retired ones included. */
    key_archive: string[];
    /**
     * The key ids in the archive that are retired. A retired key verifies what it signed and
     * authorises nothing new, so a document that lists one under `authentication`,
     * `assertionMethod` or `keyAgreement` is refused: the subject signs this list, so without it
     * a subject could put its own retired key back into circulation
     * (SECURITY-REVIEW-CRYPTO-STATE 9, DID-METHOD §3 requirement 3).
     */
    retired_keys?: string[];
    deactivated?: boolean;
    /**
     * The registry that speaks for this DID, signed by the subject like the rest of the
     * document. Federation needs it here as well as in C1: a verifier resolves the DID at its
     * home and refuses a document that names a different home, so a registry cannot quietly
     * become the authority for a DID that lives somewhere else.
     */
    home_registry?: string | null;
    passport_hash?: string;
  };
  proof: DidDocumentProof;
}

/** The method-specific id of a did:seshat identifier, or a thrown error. */
export function methodSpecificId(did: string): string {
  if (typeof did !== "string" || !did.startsWith(`did:${DID_METHOD}:`)) {
    throw new PassportError(`not a did:${DID_METHOD} identifier: ${JSON.stringify(did)}`);
  }
  const id = did.slice(`did:${DID_METHOD}:`.length);
  if (!METHOD_SPECIFIC_ID.test(id)) {
    throw new PassportError(
      `a did:${DID_METHOD} method-specific id is 64 lowercase hex characters, got ${JSON.stringify(id)}`,
    );
  }
  return id;
}

/** The canonical bytes a document's proof signs: the document without its `proof` member. */
export function didDocumentSigningInput(document: DidDocument): string {
  const { proof: _proof, ...rest } = document;
  return canonicalize(rest);
}

export interface BuildDidDocumentOptions {
  c1: C1CoreIdentity;
  /** The agent's assertion key: the document is a statement about itself. */
  assertionKey: AgentKeyPair;
  now?: Date;
  services?: DidService[];
  /** Carried into `seshat.deactivated` when the agent has been deactivated. */
  deactivated?: boolean;
  /** Optional: the passport hash this document was built from. */
  passportHash?: string;
  /**
   * The registry that speaks for this DID. Copied from the passport's own C1 claim by
   * `didDocumentForRegistration`, so the document and the passport cannot disagree.
   */
  homeRegistry?: string | null;
}

/**
 * Build and sign the DID document for a C1 payload.
 *
 * Every key in the archive appears as a verification method, retired ones included, because
 * a signature made by a retired key must still resolve. Only the current key of each role is
 * referenced from `authentication`, `assertionMethod` and `keyAgreement`: a retired key
 * verifies what it signed and authorises nothing new.
 */
export async function didDocumentFromC1(options: BuildDidDocumentOptions): Promise<DidDocument> {
  const { c1, assertionKey } = options;
  methodSpecificId(c1.did);
  if (assertionKey.role !== "assertion") {
    throw new PassportError(
      `a DID document must be signed with an assertion key, got a ${assertionKey.role} key`,
    );
  }
  const now = options.now ?? new Date();

  // The same index every resolver uses: one id, one entry, and a duplicate refused rather than
  // emitted twice. A document with four verification methods over three ids is a document whose
  // reader has to guess which one a signature means (tenth pass).
  const archive = archiveIndex(c1);
  if (archive.duplicates.length > 0) {
    throw new PassportError(
      `C1 names the key ${archive.duplicates.map((id: string) => JSON.stringify(id)).join(", ")} more than once, so no single key answers for it`,
    );
  }
  const verificationMethod: DidVerificationMethod[] = [...archive.byId.values()].map((record) => ({
    id: `${c1.did}#${record.key_id}`,
    type: record.type,
    controller: c1.did,
    publicKeyMultibase: record.public_key_multibase,
  }));

  const current = (role: "verification" | "assertion" | "agreement"): string | null => {
    const record = currentKey(c1, role);
    return record ? `${c1.did}#${record.key_id}` : null;
  };
  const authentication = current("verification");
  const assertionMethod = current("assertion");
  const keyAgreement = current("agreement");
  if (!authentication || !assertionMethod) {
    throw new PassportError("C1 has no current verification or assertion key");
  }

  // A malformed service entry is refused here rather than signed: a document this method produced
  // is one its own verifier must accept.
  const serviceIssues = validateServices(options.services, c1.did, verificationMethod.map((method) => method.id));
  if (serviceIssues.length > 0) throw new PassportError("the DID document's service entries are malformed", serviceIssues);
  const validatedServices = options.services as DidService[];

  const document: DidDocument = {
    "@context": [...DID_CONTEXTS],
    id: c1.did,
    controller: [c1.did],
    verificationMethod,
    authentication: [authentication],
    assertionMethod: [assertionMethod],
    ...(keyAgreement ? { keyAgreement: [keyAgreement] } : { keyAgreement: [] }),
    ...(options.services && options.services.length > 0 ? { service: validatedServices } : {}),
    seshat: {
      creator_did: c1.creator_did ?? null,
      ...(c1.agent_name ? { agent_name: c1.agent_name } : {}),
      ...(c1.agent_version ? { agent_version: c1.agent_version } : {}),
      key_archive: [...archive.byId.keys()],
      retired_keys: [...archive.byId.values()]
        .filter((record) => record.active_until !== null)
        .map((record) => record.key_id),
      ...(options.deactivated ? { deactivated: true } : {}),
      ...(options.homeRegistry ? { home_registry: options.homeRegistry } : {}),
      ...(options.passportHash ? { passport_hash: options.passportHash } : {}),
    },
    proof: {
      type: "JsonWebSignature2020",
      created: now.toISOString(),
      proofPurpose: "assertionMethod",
      verificationMethod: `${c1.did}#${assertionKey.keyId}`,
      jws: "",
    },
  };

  const key = await signingKey(assertionKey);
  document.proof.jws = await new CompactSign(
    new TextEncoder().encode(didDocumentSigningInput(document)),
  )
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "did-document",
      kid: keyIdFor(c1.did, assertionKey.keyId),
    })
    .sign(key);

  return document;
}

export interface DidDocumentVerdict {
  valid: boolean;
  errors: string[];
  /**
   * What was checked about key retirement, and what could not be. Additive: a caller that reads
   * only `valid` is unaffected.
   */
  checks?: Array<{ id: string; status: "pass" | "fail" | "skipped"; detail: string }>;
}

export interface VerifyDidDocumentOptions {
  /**
   * The key archive this verifier holds for the DID, from a source it chose: a registry record, or
   * a C1 it already trusts. Retirement is taken from here and nowhere else, because a document is
   * not the authority on which of its own keys are retired (SPEC 11).
   */
  trustedKeyArchive?: Record<string, KeyRecord[]>;
  /** The instant to judge retirement at. Defaults to now. */
  now?: Date;
}

/**
 * Check a document on its own terms: the identifier is well formed, the proof verifies
 * against the key it names, that key is in the document, and it is the current assertion key.
 */
export async function verifyDidDocument(
  value: unknown,
  options: VerifyDidDocumentOptions = {},
): Promise<DidDocumentVerdict> {
  try {
    return await verifyDidDocumentUnguarded(value, options);
  } catch (error) {
    // Total by contract, like verifyPassport: a document shaped in a way no check expected is a
    // refusal that names the class of error (SECURITY-REVIEW-FUZZ 2).
    const kind = error instanceof Error ? error.name : "error";
    return { valid: false, errors: [`the verifier could not read this document (${kind}): a member is not shaped the way a DID document is`] };
  }
}

async function verifyDidDocumentUnguarded(
  value: unknown,
  options: VerifyDidDocumentOptions = {},
): Promise<DidDocumentVerdict> {
  const errors: string[] = [];
  const checks: Array<{ id: string; status: "pass" | "fail" | "skipped"; detail: string }> = [];
  const verdict = (): DidDocumentVerdict => ({ valid: errors.length === 0, errors, checks });
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return { valid: false, checks, errors: ["document is not a JSON object"] };
  }
  const document = value as DidDocument;
  if (typeof document.id !== "string" || !isDidSeshat(document.id)) {
    return { valid: false, checks, errors: ["document id is not a did:seshat identifier"] };
  }
  if (!Array.isArray(document.verificationMethod) || document.verificationMethod.length === 0) {
    return { valid: false, checks, errors: ["document has no verificationMethod"] };
  }
  if (!document.proof || typeof document.proof.jws !== "string") {
    return { valid: false, checks, errors: ["document has no proof"] };
  }
  if (document.proof.type !== "JsonWebSignature2020") {
    errors.push(`proof type is ${JSON.stringify(document.proof.type)}, expected JsonWebSignature2020`);
  }

  const named = document.verificationMethod.find((method) => method.id === document.proof.verificationMethod);
  if (!named) {
    errors.push(`proof names ${String(document.proof.verificationMethod)}, which is not in the document`);
  } else if (named.controller !== document.id) {
    errors.push(`key ${named.id} is controlled by ${named.controller}, not ${document.id}`);
  } else if (!(document.assertionMethod ?? []).includes(named.id)) {
    errors.push(`proof key ${named.id} is not a current assertion key of ${document.id}`);
  } else if (!named.id.startsWith(`${document.id}#`)) {
    // A document that names another DID's key id is a shape a consumer will believe and this
    // verifier cannot vouch for (SECURITY-REVIEW 8).
    errors.push(`proof key ${named.id} is not a key of ${document.id}`);
  }

  // A retired key authorises nothing new (DID-METHOD §3 requirement 3). The document is signed by
  // its subject, so a subject can put a retired key back into assertionMethod, authentication or
  // keyAgreement and a verifier that only checks the proof would believe it: the key archive in
  // the same document is what says which keys are current, and it is signed too.
  const archive = new Map(
    (Array.isArray(document.seshat?.key_archive) ? document.seshat.key_archive : []).map((entry) => [entry, entry]),
  );
  // Retirement is never taken from the document. `seshat.retired_keys` is written by the same signer
  // the rule is meant to constrain: a subject that omits it puts a retired assertion key back into
  // assertionMethod and the document verifies and resolves. So the trusted archive, when the
  // verifier holds one, is the authority; when it holds none, the check is `skipped` and says so
  // rather than passing, because offline nothing can know.
  const trustedArchive = options.trustedKeyArchive?.[document.id] ?? null;
  const judgedAt = (options.now ?? new Date()).getTime();
  const retiredFromTrusted = new Set(
    (trustedArchive ?? [])
      .filter((record) => {
        if (record.active_until === null || record.active_until === undefined) return false;
        const retiredAt = Date.parse(record.active_until);
        return !Number.isNaN(retiredAt) && retiredAt <= judgedAt;
      })
      .map((record) => record.key_id),
  );
  if (trustedArchive === null) {
    checks.push({
      id: "key-retirement",
      status: "skipped",
      detail: `no record of ${document.id}'s keys was supplied by a source this verifier chose, so whether a key in this document is retired cannot be known: the document is signed by the party the rule constrains`,
    });
  }
  // "exactly one entry in authentication and assertionMethod" (DID-METHOD 3): a document that lists
  // two keys for a purpose is a document two readers can read differently, and a resolver has no
  // way to pick (SECURITY-REVIEW-DOCS 12).
  for (const [purpose, list] of [
    ["authentication", document.authentication],
    ["assertionMethod", document.assertionMethod],
    ["keyAgreement", document.keyAgreement],
  ] as const) {
    if (Array.isArray(list) && list.length > 1) {
      errors.push(
        `${purpose} names ${list.length} keys: a document names exactly one key per purpose, or two readers can resolve two different keys from it`,
      );
    }
    for (const id of Array.isArray(list) ? list : []) {
      const keyId = String(id).split("#")[1] ?? "";
      if (retiredFromTrusted.has(keyId)) {
        const conflict = `${purpose} names ${keyId}, which the key record this verifier holds says was retired: a retired key verifies what it signed and authorises nothing new, and this document cannot say otherwise`;
        errors.push(conflict);
        checks.push({ id: "key-retirement", status: "fail", detail: conflict });
      } else if (archive.size > 0 && !archive.has(keyId)) {
        errors.push(
          `${purpose} names ${keyId}, which is not a key of ${document.id}'s archive: a key that is not in the archive is one this document cannot speak for`,
        );
      }
    }
  }

  // Optional service entries: absent is complete, present must be well formed, and they are covered
  // by the proof like every other member (DID-METHOD §3 requirement 8).
  if (document.service !== undefined) {
    const serviceIssues = validateServices(
      document.service,
      document.id,
      document.verificationMethod.map((method) => method.id),
    );
    if (serviceIssues.length > 0) {
      errors.push(`the document's service entries are malformed: ${serviceIssues.join("; ")}`);
      checks.push({ id: "service", status: "fail", detail: serviceIssues.join("; ") });
    } else {
      checks.push({
        id: "service",
        status: "pass",
        detail: `${(document.service as unknown[]).length} service entr(y/ies), each a fragment of this DID, covered by the proof`,
      });
    }
  }

  if (errors.length === 0 && named) {
    // The signature must cover the document in front of us, not merely be a valid JWS: a
    // compact JWS verifies against its own payload, so compare the payload to the document.
    const parts = document.proof.jws.split(".");
    if (parts.length !== 3) {
      errors.push("the document's proof is not a compact JWS");
    } else {
      const signed = Buffer.from(parts[1] as string, "base64url").toString("utf8");
      if (signed !== didDocumentSigningInput(document)) {
        errors.push("the document does not match the bytes its proof signed");
      } else {
        try {
          await compactVerify(document.proof.jws, publicJwkFromMultibase(named.publicKeyMultibase), { algorithms: ["EdDSA"] });
        } catch {
          errors.push("the document's proof does not verify against the key it names");
        }
      }
    }
  }
  return verdict();
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

/**
 * Where a document can come from. A resolver is configured with one or more; the method
 * specification (§5) describes the three profiles and what each one trusts.
 */
export interface DidSource {
  readonly name: string;
  /** The raw document, or null when this source does not have it. Throws on transport errors. */
  get(did: string): Promise<unknown | null>;
  /**
   * The document with the metadata the source publishes beside it — a deactivation, a
   * creation or update time — or null when this source does not have it. Sources that
   * publish only a bare document leave this out; the resolver then falls back to `get`.
   */
  getResolution?(did: string): Promise<{ document: unknown; metadata: DidDocumentMetadata } | null>;
}

/** A source backed by a map, for tests and for an in-process resolver. */
export class MemoryDidSource implements DidSource {
  readonly name = "memory";
  private readonly documents = new Map<string, unknown>();

  constructor(documents: Record<string, unknown> | Map<string, unknown> = {}) {
    const entries = documents instanceof Map ? documents.entries() : Object.entries(documents);
    for (const [did, document] of entries) this.documents.set(did, document);
  }

  set(did: string, document: unknown): void {
    this.documents.set(did, document);
  }

  async get(did: string): Promise<unknown | null> {
    return this.documents.get(did) ?? null;
  }
}

/** A source backed by a directory: `<dir>/<method-specific-id>.json`, one document per file. */
export class FileDidSource implements DidSource {
  readonly name: string;
  /**
   * True when the source was given one document rather than a directory of them.
   *
   * `did document --out <file>` writes a single document, and a resolver pointed at that file used to fail with
   * ENOTDIR - the caller had to guess that a directory of `<id>.json` files is what this wants. A file is what the
   * CLI itself produces, so it is what this accepts.
   */
  private readonly singleFile: boolean;
  constructor(private readonly dir: string) {
    this.name = `file:${dir}`;
    this.singleFile = (() => {
      try {
        return statSync(dir).isFile();
      } catch {
        return false;
      }
    })();
  }

  /** The path this source reads for a DID: a directory's `<id>.json`, or the one file it was given. */
  pathFor(did: string): string {
    return this.singleFile ? this.dir : join(this.dir, `${methodSpecificId(did)}.json`);
  }

  async get(did: string): Promise<unknown | null> {
    const path = this.pathFor(did);
    try {
      const text = readFileSync(path, "utf8");
      return JSON.parse(text) as unknown;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return null;
      throw new PassportError(
        `file source could not read ${did} from ${path}: ${error instanceof Error ? error.message : "?"}`,
      );
    }
  }
}

/** The URL a did:seshat document is published at under an HTTPS well-known base. */
export function didDocumentUrl(baseUrl: string, did: string): string {
  const id = methodSpecificId(did);
  return `${baseUrl.replace(/\/+$/, "")}/did/${DID_METHOD}/${id}`;
}

export interface HttpDidSourceOptions extends HttpTransport {
  /** Milliseconds before a fetch is abandoned. Default 5000. */
  timeoutMs?: number;
  /**
   * Called once for every request this source sends, before it is sent. A caller that reports what
   * a verification cost has to count the request where it is made; resolving a DID is a request to
   * a registry like any other, and it was the one path nobody counted (sixth pass).
   */
  onRequest?: () => void;
}

/**
 * A source backed by an HTTPS endpoint that serves `{base}/did/seshat/{id}`.
 *
 * Transport failures are surfaced, never swallowed: a resolver that treats "the server was
 * down" as "no such DID" would let an outage turn into a false negative.
 */
export class HttpDidSource implements DidSource {
  readonly name: string;
  private readonly options: HttpDidSourceOptions;

  constructor(
    private readonly baseUrl: string,
    options: HttpDidSourceOptions = {},
  ) {
    this.name = `https:${baseUrl}`;
    this.options = options;
  }

  async get(did: string): Promise<unknown | null> {
    return (await this.getResolution(did))?.document ?? null;
  }

  /**
   * Read the source as a DID resolution result.
   *
   * The DID resolution HTTP(S) binding lets a resolver ask for the document together with its
   * metadata, and this is what makes a registry-side deactivation visible to a caller: the
   * signed document cannot be rewritten by anyone but its subject, so the registry reports
   * the deactivation beside it. A source that answers with a bare document is still accepted.
   */
  async getResolution(did: string): Promise<{ document: unknown; metadata: DidDocumentMetadata } | null> {
    const url = didDocumentUrl(this.baseUrl, did);
    const response = await httpRequest(url, {
      accept: "application/did-resolution+json, application/did+json, application/json",
      ...(this.options.onRequest !== undefined ? { onRequest: this.options.onRequest } : {}),
      ...(this.options.ca !== undefined ? { ca: this.options.ca } : {}),
      ...(this.options.timeoutMs !== undefined ? { timeoutMs: this.options.timeoutMs } : {}),
      ...(this.options.signal !== undefined ? { signal: this.options.signal } : {}),
    });
    if (response.status === 404) return null;
    if (response.status < 200 || response.status >= 300) {
      throw new PassportError(`http source returned ${response.status} for ${did}`);
    }
    let body: unknown;
    try {
      body = JSON.parse(response.body) as unknown;
    } catch {
      throw new PassportError(`http source returned something that is not JSON for ${did}`);
    }
    if (body !== null && typeof body === "object" && "didDocument" in (body as Record<string, unknown>)) {
      const result = body as { didDocument: unknown; didDocumentMetadata?: DidDocumentMetadata };
      return { document: result.didDocument, metadata: result.didDocumentMetadata ?? {} };
    }
    return { document: body, metadata: {} };
  }
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

export type DidResolutionError =
  | "invalidDid"
  | "methodNotSupported"
  | "notFound"
  | "invalidDocument"
  | "sourceUnavailable";

export interface DidResolutionMetadata {
  /**
   * The media type of the representation returned. Present when there is a document to describe, absent when
   * there is none: the Resolve algorithm names a media type in its success branch and not in the branch that
   * answers for a deactivated DID, and a type for a document nobody is handed describes nothing.
   */
  contentType?: string;
  error?: DidResolutionError;
  errorMessage?: string;
}

export interface DidDocumentMetadata {
  created?: string;
  updated?: string;
  deactivated?: boolean;
}

export interface DidResolutionResult {
  didResolutionMetadata: DidResolutionMetadata;
  didDocument: DidDocument | null;
  didDocumentMetadata: DidDocumentMetadata;
}

const CONTENT_TYPE = "application/did+json";

export interface ResolverCacheOptions {
  /** How many DIDs to keep. The paper says 10,000, which is also the default here. */
  maxEntries?: number;
  /** How long an answer stays usable. The paper says 15 minutes, which is the default here. */
  ttlMs?: number;
  /** The clock, so a test can age an entry without waiting for it. */
  now?: () => number;
}

export interface ResolverOptions {
  sources: DidSource[];
  /**
   * A bounded, time-limited cache of resolved documents (R-052).
   *
   * `false` turns it off. A cache is an answer this resolver gave a moment ago, so a caller that
   * wants every resolution to reach the source asks for that.
   */
  cache?: ResolverCacheOptions | false;
  /**
   * Sources for other DID methods, by method name (R-051): `{ ion: new DidIonSource({...}) }`.
   *
   * A resolver that can only answer `did:seshat` is a resolver that only works inside one network, and
   * R-051 asks for `did:web` and `did:ion` beside it. Routing is explicit rather than a search through
   * every source: a method a caller has not configured gets `methodNotSupported`, which is a different
   * answer from "no such DID" and is the one a caller can act on.
   */
  otherMethods?: Record<string, DidSource>;
}

/** What the resolver remembers about one DID. */
interface CachedResolution {
  at: number;
  result: DidResolutionResult;
}

const DEFAULT_CACHE_ENTRIES = 10_000;
const DEFAULT_CACHE_TTL_MS = 15 * 60 * 1000;

/**
 * Resolve did:seshat identifiers against an ordered list of sources.
 *
 * Order matters and is the resolver's policy, not the method's: the first source that
 * answers wins, but an answer that fails verification is an error rather than a miss, so a
 * tampered document cannot be skipped in favour of a friendlier one further down the list.
 */
export class SeshatResolver {
  private readonly sources: DidSource[];
  /**
   * The newest document this resolver has accepted, per DID, by the time its proof was created.
   *
   * A document carries no serial and no expiry, so a source that serves an older copy - a file, a
   * mirror, a cache, an attacker in front of the registry - replays a deactivation away and the
   * document verifies, because its proof covers the document in front of it. Keeping the newest
   * `proof.created` seen per DID is what turns "older" into something this resolver can refuse
   * (SECURITY-REVIEW-CRYPTO-STATE 9). It is memory, not a stored history: a fresh process starts
   * with nothing, and two documents signed at the same instant are indistinguishable.
   */
  private readonly newest: Map<string, string> = new Map();

  /**
   * The cache (R-052): the last `maxEntries` documents this resolver accepted, each good for `ttlMs`.
   *
   * Only answers are cached. A miss is not a fact worth remembering - a DID that is not in a file
   * source today may be there in a minute - and an error is a statement about a source rather than
   * about the DID. The map's insertion order is the eviction order: a hit moves the entry to the end,
   * so the oldest *unused* entry is the one that goes.
   */
  private readonly cache: Map<string, CachedResolution> | null;
  private readonly cacheMax: number;
  private readonly cacheTtlMs: number;
  private readonly cacheNow: () => number;

  /** Sources for methods this resolver answers beside `did:seshat`, by method name. */
  private readonly otherMethods: Record<string, DidSource>;

  constructor(options: ResolverOptions) {
    if (!options.sources || options.sources.length === 0) {
      throw new PassportError("a resolver needs at least one document source");
    }
    this.sources = [...options.sources];
    this.otherMethods = { ...(options.otherMethods ?? {}) };
    const cache: ResolverCacheOptions = options.cache === false || options.cache === undefined ? {} : options.cache;
    this.cache = options.cache === false ? null : new Map();
    this.cacheMax = Math.max(1, Math.trunc(cache.maxEntries ?? DEFAULT_CACHE_ENTRIES));
    this.cacheTtlMs = Math.max(0, cache.ttlMs ?? DEFAULT_CACHE_TTL_MS);
    this.cacheNow = cache.now ?? (() => Date.now());
  }

  /** How many answers the cache is holding. */
  cacheSize(): number {
    return this.cache?.size ?? 0;
  }

  /** Forget everything, as a caller does when it has reason to doubt what it was told. */
  clearCache(): void {
    this.cache?.clear();
  }

  private cached(did: string): DidResolutionResult | null {
    if (this.cache === null) return null;
    const entry = this.cache.get(did);
    if (entry === undefined) return null;
    if (this.cacheNow() - entry.at >= this.cacheTtlMs) {
      this.cache.delete(did);
      return null;
    }
    // A hit is a use: move it to the end so the eviction order stays least-recently-used.
    this.cache.delete(did);
    this.cache.set(did, entry);
    return entry.result;
  }

  private remember(did: string, result: DidResolutionResult): void {
    if (this.cache === null) return;
    this.cache.delete(did);
    this.cache.set(did, { at: this.cacheNow(), result });
    while (this.cache.size > this.cacheMax) {
      const oldest = this.cache.keys().next();
      if (oldest.done === true) break;
      this.cache.delete(oldest.value);
    }
  }

  async resolve(did: string): Promise<DidResolutionResult> {
    if (typeof did !== "string" || !did.startsWith("did:")) {
      return {
        didResolutionMetadata: { contentType: CONTENT_TYPE, error: "invalidDid", errorMessage: "not a DID" },
        didDocument: null,
        didDocumentMetadata: {},
      };
    }
    if (!did.startsWith(`did:${DID_METHOD}:`)) {
      // Another method, when the caller configured a source for it (R-051). The document is checked for
      // the one thing this resolver can check about a foreign method - that it is the document for the
      // DID that was asked for - and nothing is claimed about how that method's own trust works.
      const method = did.split(":")[1] ?? "";
      const source = this.otherMethods[method];
      if (source === undefined) {
        return {
          didResolutionMetadata: {
            contentType: CONTENT_TYPE,
            error: "methodNotSupported",
            errorMessage: `this resolver resolves did:${DID_METHOD}${Object.keys(this.otherMethods).length > 0 ? ` and ${Object.keys(this.otherMethods).join(", ")}` : ""}`,
          },
          didDocument: null,
          didDocumentMetadata: {},
        };
      }
      try {
        const resolution =
          source.getResolution === undefined
            ? { document: await source.get(did), metadata: {} }
            : await source.getResolution(did);
        if (resolution === null || resolution.document === null) {
          return {
            didResolutionMetadata: { contentType: CONTENT_TYPE, error: "notFound", errorMessage: `${source.name} has no document for this DID` },
            didDocument: null,
            didDocumentMetadata: {},
          };
        }
        const named = (resolution.document as { id?: unknown }).id;
        if (named !== did) {
          return {
            didResolutionMetadata: {
              contentType: CONTENT_TYPE,
              error: "invalidDocument",
              errorMessage: `the document from ${source.name} is about ${JSON.stringify(named)}, and ${did} was asked for`,
            },
            didDocument: null,
            didDocumentMetadata: {},
          };
        }
        return {
          didResolutionMetadata: { contentType: CONTENT_TYPE },
          didDocument: resolution.document as DidDocument,
          didDocumentMetadata: resolution.metadata ?? {},
        };
      } catch (error) {
        return {
          didResolutionMetadata: {
            contentType: CONTENT_TYPE,
            error: "sourceUnavailable",
            errorMessage: error instanceof Error ? error.message : `the ${method} source failed`,
          },
          didDocument: null,
          didDocumentMetadata: {},
        };
      }
    }
    if (!isDidSeshat(did)) {
      return {
        didResolutionMetadata: {
          contentType: CONTENT_TYPE,
          error: "invalidDid",
          errorMessage: `a did:${DID_METHOD} identifier is did:${DID_METHOD}: followed by 64 lowercase hex characters`,
        },
        didDocument: null,
        didDocumentMetadata: {},
      };
    }

    const cached = this.cached(did);
    if (cached !== null) return cached;

    let lastError: DidResolutionMetadata | null = null;
    for (const source of this.sources) {
      let raw: unknown | null;
      let metadata: DidDocumentMetadata = {};
      try {
        if (source.getResolution) {
          const result = await source.getResolution(did);
          raw = result?.document ?? null;
          metadata = result?.metadata ?? {};
        } else {
          raw = await source.get(did);
        }
      } catch (error) {
        lastError = {
          contentType: CONTENT_TYPE,
          error: "sourceUnavailable",
          errorMessage: `${source.name}: ${error instanceof Error ? error.message : "?"}`,
        };
        continue;
      }
      if (raw === null) continue;

      const document = raw as DidDocument;
      if (document.id !== did) {
        return {
          didResolutionMetadata: {
            contentType: CONTENT_TYPE,
            error: "invalidDocument",
            errorMessage: `${source.name} returned a document for ${String(document.id)}`,
          },
          didDocument: null,
          didDocumentMetadata: {},
        };
      }
      const verdict = await verifyDidDocument(document);
      if (!verdict.valid) {
        return {
          didResolutionMetadata: {
            contentType: CONTENT_TYPE,
            error: "invalidDocument",
            errorMessage: `${source.name}: ${verdict.errors.join("; ")}`,
          },
          didDocument: null,
          didDocumentMetadata: {},
        };
      }
      // Refuse a document older than one this resolver already accepted for this DID.
      const created = typeof document.proof?.created === "string" ? document.proof.created : null;
      const previous = this.newest.get(did);
      if (created !== null && previous !== undefined && created < previous) {
        return {
          didResolutionMetadata: {
            contentType: CONTENT_TYPE,
            error: "invalidDocument",
            errorMessage: `${source.name} returned a document created ${created}, older than the ${previous} this resolver already accepted for ${did}: a document has no serial, so a resolver refuses one that goes backwards`,
          },
          didDocument: null,
          didDocumentMetadata: {},
        };
      }
      if (created !== null && (previous === undefined || created > previous)) this.newest.set(did, created);

      const resolvedMetadata: DidDocumentMetadata = { ...metadata };
      if (!resolvedMetadata.created && document.proof?.created) resolvedMetadata.created = document.proof.created;
      // The document's own member, or the metadata the source published beside it: a
      // registry-side deactivation arrives the second way, because only the subject can
      // sign a document that says it is deactivated.
      const deactivated = document.seshat?.deactivated === true || metadata.deactivated === true;
      if (deactivated) resolvedMetadata.deactivated = true;
      // W3C DID Resolution, the Resolve algorithm, step 5.2, is normative here: a deactivated DID resolves to
      // no document, with `deactivated` in the document metadata. Serving the document with a flag beside it
      // was this resolver's own choice, and it is not the one the algorithm makes - a caller that asks for a
      // document and is handed one cannot tell a live DID from a dead one without reading metadata it did not
      // ask for. Nothing is lost by following the algorithm: `deactivated: true` is what tells a caller why
      // the document is absent, and it is distinguishable from `notFound`, which carries no document metadata.
      const answer: DidResolutionResult = {
        didResolutionMetadata: deactivated ? {} : { contentType: CONTENT_TYPE },
        didDocument: deactivated ? null : document,
        didDocumentMetadata: resolvedMetadata,
      };
      this.remember(did, answer);
      return answer;
    }

    if (lastError) {
      return { didResolutionMetadata: lastError, didDocument: null, didDocumentMetadata: {} };
    }
    return {
      didResolutionMetadata: {
        contentType: CONTENT_TYPE,
        error: "notFound",
        errorMessage: `no source holds a document for ${did}`,
      },
      didDocument: null,
      didDocumentMetadata: {},
    };
  }
}

/** The verification method a document publishes for a key id such as `assertion-1`. */
export function findVerificationMethod(
  document: DidDocument,
  keyId: string,
): DidVerificationMethod | null {
  const fragment = keyId.includes("#") ? keyId.slice(keyId.indexOf("#") + 1) : keyId;
  return (
    document.verificationMethod.find((method) => method.id === `${document.id}#${fragment}`) ?? null
  );
}
