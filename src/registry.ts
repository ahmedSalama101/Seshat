// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Pangea registry (OAP v0.4, Phase 5).
 *
 * A small HTTP service that does four things, all of them things the previous phases said
 * were missing:
 *
 *   1. agents and issuers register, publishing a passport and a signed DID document;
 *   2. the registry serves those documents at `/did/pangea/<id>`, which is the HTTPS
 *      resolution profile from docs/DID-METHOD-PANGEA.md §5.2;
 *   3. it publishes one status list, so revocation has a canonical home;
 *   4. it verifies a passport online, filling in issuer cards the presenter did not ship and
 *      checking its own records.
 *
 * What it is not: an authority. It records what people told it and checks that each claim is
 * signed. A DID registered here is a DID that exists and has keys; it is not a DID whose
 * owner has been vetted. Registration is open by design, and the honest consequence is that
 * "registered" means "known to this registry", not "trustworthy".
 *
 * Storage is a JSON file, replaced atomically on every write. Phase 6 swaps it for a
 * database behind the same `RegistryStore` interface.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  didDocumentFromC1,
  verifyDidDocument,
  type DidDocument,
} from "./didresolver.js";
import { decodeLayerCredential, issueLayerCredential, PassportError } from "./issue.js";
import { SAMPLE_SCRIBE, sampleC1 } from "./sample.js";
import { issueStatusListCredential, statusEntry, type StatusListFetcher } from "./statuslist.js";
import { generateAgentIdentity, identityFromFile, keyFileFromIdentity, type AgentKeyFile } from "./keys.js";
import { verifyPassport, type VerifyResult } from "./verify.js";
import type { AgentIdentity, C1CoreIdentity, IssuerRole, PassportEnvelope } from "./types.js";

export const REGISTRY_FILE = "registry.json";
export const REGISTRY_KEYS_FILE = "registry.keys.json";
export const REGISTRY_ADMIN_FILE = "admin.token";

export type RegistryKind = "agent" | "issuer";

export interface RegistryRecord {
  did: string;
  kind: RegistryKind;
  /** For issuers: the role the passport's layers claim for them. */
  issuer_role: IssuerRole | null;
  registered_at: string;
  passport_hash: string;
  /** The agent's own C1 credential, so a verifier can resolve its key without being shipped it. */
  c1_credential: string;
  did_document: DidDocument;
  /** The bit this DID owns in the registry's status list. */
  status_list_index: number;
  revoked: boolean;
  revoked_at: string | null;
  revoked_reason: string | null;
}

export interface RegistryState {
  registry_did: string;
  next_index: number;
  records: Record<string, RegistryRecord>;
  updated_at: string;
}

/** A tiny persistent store: one JSON file, replaced atomically. */
export class RegistryStore {
  readonly dir: string;
  private state: RegistryState;

  constructor(options: { dir: string }) {
    this.dir = options.dir;
    mkdirSync(this.dir, { recursive: true });
    const path = join(this.dir, REGISTRY_FILE);
    if (existsSync(path)) {
      this.state = JSON.parse(readFileSync(path, "utf8")) as RegistryState;
    } else {
      const identity = loadOrCreateRegistryIdentity(this.dir);
      this.state = {
        registry_did: identity.did,
        next_index: 0,
        records: {},
        updated_at: new Date().toISOString(),
      };
      this.persist();
    }
    // Create the admin token at construction, so the operator finds it before the first write.
    loadOrCreateAdminToken(this.dir);
  }

  get identity(): AgentIdentity {
    return loadOrCreateRegistryIdentity(this.dir);
  }

  get registryDid(): string {
    return this.state.registry_did;
  }

  get adminToken(): string {
    return loadOrCreateAdminToken(this.dir);
  }

  get(did: string): RegistryRecord | null {
    return this.state.records[did] ?? null;
  }

  all(): RegistryRecord[] {
    return Object.values(this.state.records);
  }

  /** Register a DID, or replace its record when the same DID registers again. */
  register(input: {
    did: string;
    kind: RegistryKind;
    issuerRole?: IssuerRole | null;
    passportHash: string;
    c1Credential: string;
    didDocument: DidDocument;
    now?: Date;
  }): RegistryRecord {
    const existing = this.state.records[input.did];
    const index = existing ? existing.status_list_index : this.state.next_index;
    if (!existing) this.state.next_index += 1;
    const record: RegistryRecord = {
      did: input.did,
      kind: input.kind,
      issuer_role: input.issuerRole ?? existing?.issuer_role ?? null,
      registered_at: (input.now ?? new Date()).toISOString(),
      passport_hash: input.passportHash,
      c1_credential: input.c1Credential,
      did_document: input.didDocument,
      status_list_index: index,
      revoked: existing?.revoked ?? false,
      revoked_at: existing?.revoked_at ?? null,
      revoked_reason: existing?.revoked_reason ?? null,
    };
    this.state.records[input.did] = record;
    this.touch();
    return record;
  }

  revoke(did: string, reason: string, now: Date = new Date()): RegistryRecord {
    const record = this.state.records[did];
    if (!record) throw new PassportError(`${did} is not registered`);
    record.revoked = true;
    record.revoked_at = now.toISOString();
    record.revoked_reason = reason;
    this.touch();
    return record;
  }

  private touch(): void {
    this.state.updated_at = new Date().toISOString();
    this.persist();
  }

  private persist(): void {
    const path = join(this.dir, REGISTRY_FILE);
    const tmp = `${path}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    renameSync(tmp, path);
  }
}

function loadOrCreateRegistryIdentity(dir: string): AgentIdentity {
  const path = join(dir, REGISTRY_KEYS_FILE);
  if (existsSync(path)) {
    return identityFromFile(JSON.parse(readFileSync(path, "utf8")) as AgentKeyFile);
  }
  const identity = generateAgentIdentity();
  writeFileSync(path, JSON.stringify(keyFileFromIdentity(identity), null, 2), { mode: 0o600 });
  chmodSync(path, 0o600);
  return identity;
}

function loadOrCreateAdminToken(dir: string): string {
  const path = join(dir, REGISTRY_ADMIN_FILE);
  if (existsSync(path)) return readFileSync(path, "utf8").trim();
  const token = randomBytes(24).toString("base64url");
  writeFileSync(path, `${token}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
  return token;
}

export interface RegistryServerOptions {
  dir: string;
  port?: number;
  host?: string;
  /** Base URL the registry publishes in its identifiers. Derived from the port when omitted. */
  publicBaseUrl?: string;
  now?: () => Date;
}

export interface RunningRegistry {
  url: string;
  registryDid: string;
  listId: string;
  store: RegistryStore;
  close(): Promise<void>;
}

interface Reply {
  status: number;
  body: unknown;
}

function json(reply: ServerResponse, result: Reply): void {
  const body = JSON.stringify(result.body, null, 2);
  reply.writeHead(result.status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  reply.end(body);
}

async function readBody(request: IncomingMessage, limit = 2 * 1024 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = chunk as Buffer;
    size += buffer.length;
    if (size > limit) throw new PassportError("request body is too large");
    chunks.push(buffer);
  }
  if (chunks.length === 0) return null;
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new PassportError("request body is not valid JSON");
  }
}

/**
 * Start the registry. Returns once it is listening, with the URL it can be reached at.
 *
 * Nothing here is behind a framework: a `node:http` server, a switch on method and path, and
 * a store. That is deliberate — the point of this phase is that the service runs, not that a
 * framework was chosen.
 */
export async function startRegistryServer(options: RegistryServerOptions): Promise<RunningRegistry> {
  const store = new RegistryStore({ dir: options.dir });
  const identity = store.identity;
  const clock = options.now ?? (() => new Date());
  let publicBaseUrl = options.publicBaseUrl ?? "";

  const listId = (): string => `${publicBaseUrl.replace(/\/+$/, "")}/statuslist`;

  // The registry's own C1 credential, so a verifier can resolve the key that signs its
  // status list. It is published, not secret: it is the registry's public identity.
  const registryCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Pangea Registry", version: "0.4.0" }, clock()),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: clock(),
  });

  const statusListCredential = async (): Promise<string> => {
    const revoked = store.all().filter((record) => record.revoked).map((record) => record.status_list_index);
    return await issueStatusListCredential({
      issuerDid: identity.did,
      issuerKey: identity.keys.verification,
      id: listId(),
      revoked,
      now: clock(),
    });
  };

  const fetcher: StatusListFetcher = {
    name: "registry",
    async fetch(id: string) {
      return id === listId() ? await statusListCredential() : null;
    },
  };

  const server: Server = createServer((request, response) => {
    void (async () => {
      try {
        const url = new URL(request.url ?? "/", publicBaseUrl || "http://localhost");
        const path = url.pathname;
        const method = request.method ?? "GET";

        if (method === "GET" && path === "/health") {
          return json(response, {
            status: 200,
            body: {
              ok: true,
              registry_did: store.registryDid,
              list_id: listId(),
              agents: store.all().filter((record) => record.kind === "agent").length,
              issuers: store.all().filter((record) => record.kind === "issuer").length,
              revoked: store.all().filter((record) => record.revoked).length,
            },
          });
        }

        // DID resolution, HTTPS well-known profile (docs/DID-METHOD-PANGEA.md §5.2).
        if (method === "GET" && path.startsWith("/did/pangea/")) {
          const id = path.slice("/did/pangea/".length);
          const record = store.get(`did:pangea:${id}`);
          if (!record) return json(response, { status: 404, body: { error: "notFound", did: `did:pangea:${id}` } });
          return json(response, { status: 200, body: record.did_document });
        }

        if (method === "GET" && path === "/statuslist") {
          return json(response, { status: 200, body: await statusListCredential() });
        }

        if (method === "GET" && path.startsWith("/registry/")) {
          const did = decodeURIComponent(path.slice("/registry/".length));
          const record = store.get(did);
          if (!record) return json(response, { status: 404, body: { error: "notFound", did } });
          return json(response, {
            status: 200,
            body: {
              ...record,
              did_document: record.did_document.id,
              c1_credential: undefined,
            },
          });
        }

        if (method === "GET" && path === "/registry") {
          return json(response, {
            status: 200,
            body: store.all().map((record) => ({
              did: record.did,
              kind: record.kind,
              issuer_role: record.issuer_role,
              registered_at: record.registered_at,
              status_list_index: record.status_list_index,
              revoked: record.revoked,
            })),
          });
        }

        if (method === "POST" && path === "/register") {
          const body = (await readBody(request)) as {
            passport?: PassportEnvelope;
            did_document?: DidDocument;
            kind?: RegistryKind;
            issuer_role?: IssuerRole;
          } | null;
          if (!body?.passport || !body.did_document) {
            return json(response, { status: 400, body: { error: "passport and did_document are required" } });
          }
          const kind: RegistryKind = body.kind === "issuer" ? "issuer" : "agent";

          // The passport must verify on its own terms first. Revocation is not checked here:
          // the registry is the thing that publishes the list, so it cannot require it yet.
          const verdict = await verifyPassport(body.passport, { now: clock(), allowUncheckedRevocation: true });
          if (!verdict.valid) {
            return json(response, {
              status: 422,
              body: { error: "passport does not verify", errors: verdict.errors },
            });
          }
          const subject = verdict.subject?.did;
          const c1 = body.passport.credentials.C1_core_identity;
          if (!subject || typeof c1 !== "string") {
            return json(response, { status: 422, body: { error: "passport has no subject" } });
          }
          if (body.did_document.id !== subject) {
            return json(response, {
              status: 422,
              body: { error: `the DID document is for ${body.did_document.id}, not ${subject}` },
            });
          }
          const documentVerdict = await verifyDidDocument(body.did_document);
          if (!documentVerdict.valid) {
            return json(response, {
              status: 422,
              body: { error: "DID document does not verify", errors: documentVerdict.errors },
            });
          }
          const record = store.register({
            did: subject,
            kind,
            issuerRole: body.issuer_role ?? null,
            passportHash: body.passport.passport_meta.passport_hash,
            c1Credential: c1,
            didDocument: body.did_document,
            now: clock(),
          });
          return json(response, {
            status: 201,
            body: {
              registered: true,
              did: record.did,
              kind: record.kind,
              status_list_index: record.status_list_index,
              status_entry: statusEntry(listId(), record.status_list_index),
              document_url: `${publicBaseUrl}/did/pangea/${record.did.slice("did:pangea:".length)}`,
            },
          });
        }

        if (method === "POST" && path === "/revoke") {
          const token = (request.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
          if (token !== store.adminToken) {
            return json(response, { status: 401, body: { error: "the registry admin token is required" } });
          }
          const body = (await readBody(request)) as { did?: string; reason?: string } | null;
          if (!body?.did) return json(response, { status: 400, body: { error: "did is required" } });
          try {
            const record = store.revoke(body.did, body.reason ?? "unspecified", clock());
            return json(response, {
              status: 200,
              body: { revoked: true, did: record.did, status_list_index: record.status_list_index },
            });
          } catch (error) {
            return json(response, { status: 404, body: { error: error instanceof Error ? error.message : "?" } });
          }
        }

        if (method === "POST" && path === "/verify") {
          const body = (await readBody(request)) as { passport?: PassportEnvelope } | null;
          if (!body?.passport) return json(response, { status: 400, body: { error: "passport is required" } });
          return json(response, {
            status: 200,
            body: await verifyOnline(store, fetcher, body.passport, clock(), registryCard),
          });
        }

        return json(response, { status: 404, body: { error: "no such route", path, method } });
      } catch (error) {
        return json(response, {
          status: 500,
          body: { error: error instanceof Error ? error.message : "unexpected error" },
        });
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 8080, options.host ?? "127.0.0.1", () => resolve());
  });

  const address = server.address();
  const port = typeof address === "object" && address ? address.port : (options.port ?? 8080);
  if (!publicBaseUrl) publicBaseUrl = options.publicBaseUrl ?? `http://127.0.0.1:${port}`;
  publicBaseUrl = publicBaseUrl.replace(/\/+$/, "");

  return {
    url: publicBaseUrl,
    registryDid: store.registryDid,
    listId: listId(),
    store,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Online verification: everything `verifyPassport` does, plus the two things only a registry
 * can add — the issuer cards the presenter did not ship, and whether the parties are known
 * here.
 */
export async function verifyOnline(
  store: RegistryStore,
  fetcher: StatusListFetcher,
  passport: PassportEnvelope,
  now: Date,
  registryCard?: string,
): Promise<{
  valid: boolean;
  offline: VerifyResult;
  registry: {
    subject_registered: boolean;
    subject_revoked: boolean;
    issuers: { did: string; registered: boolean; revoked: boolean; role: IssuerRole | null }[];
    unknown_issuers: string[];
    cards_added: string[];
  };
}> {
  // Fill in any issuer card the passport does not carry, from the registry's own records.
  const enriched: PassportEnvelope = { ...passport, issuers: { ...(passport.issuers ?? {}) } };
  const cardsAdded: string[] = [];

  // The registry's own card, so its status list can be checked.
  if (registryCard && enriched.issuers[store.registryDid] === undefined) {
    enriched.issuers[store.registryDid] = registryCard;
  }
  for (const credential of Object.values(passport.credentials)) {
    if (typeof credential !== "string") continue;
    let issuer: string | null = null;
    try {
      issuer = decodeLayerCredential(credential).iss;
    } catch {
      continue;
    }
    if (typeof issuer !== "string") continue;
    if (enriched.issuers[issuer] !== undefined) continue;
    const record = store.get(issuer);
    if (record) {
      enriched.issuers[issuer] = record.c1_credential;
      cardsAdded.push(issuer);
    }
  }

  const offline = await verifyPassport(enriched, { statusLists: fetcher, now });
  const subjectDid = offline.subject?.did ?? "";
  // The subject's own card is resolved from C1, so it is not a card the registry supplied.
  const added = cardsAdded.filter((did) => did !== subjectDid);
  const subjectRecord = subjectDid ? store.get(subjectDid) : null;

  const issuers = offline.layers
    .filter((layer) => layer.present && typeof layer.issuer === "string")
    .map((layer) => layer.issuer as string)
    .filter((did, index, all) => all.indexOf(did) === index)
    .map((did) => {
      const record = store.get(did);
      return { did, registered: record !== null, revoked: record?.revoked ?? false, role: record?.issuer_role ?? null };
    });

  const unknown = issuers.filter((issuer) => !issuer.registered).map((issuer) => issuer.did);
  const valid =
    offline.valid &&
    subjectRecord !== null &&
    !subjectRecord.revoked &&
    unknown.length === 0 &&
    !issuers.some((issuer) => issuer.revoked);

  return {
    valid,
    offline,
    registry: {
      subject_registered: subjectRecord !== null,
      subject_revoked: subjectRecord?.revoked ?? false,
      issuers,
      unknown_issuers: unknown,
      cards_added: added,
    },
  };
}

/** A small client, so the CLI and the tests do not each grow their own fetch calls. */
export class RegistryClient {
  constructor(private readonly baseUrl: string) {}

  private async call(method: string, path: string, body?: unknown, token?: string): Promise<{ status: number; body: unknown }> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      // leave as text
    }
    return { status: response.status, body: parsed };
  }

  async health(): Promise<Record<string, unknown>> {
    return (await this.call("GET", "/health")).body as Record<string, unknown>;
  }

  async register(input: {
    passport: PassportEnvelope;
    didDocument: DidDocument;
    kind?: RegistryKind;
    issuerRole?: IssuerRole;
  }): Promise<{ status: number; body: Record<string, unknown> }> {
    const result = await this.call("POST", "/register", {
      passport: input.passport,
      did_document: input.didDocument,
      kind: input.kind ?? "agent",
      ...(input.issuerRole ? { issuer_role: input.issuerRole } : {}),
    });
    return { status: result.status, body: result.body as Record<string, unknown> };
  }

  async verify(passport: PassportEnvelope): Promise<Record<string, unknown>> {
    return (await this.call("POST", "/verify", { passport })).body as Record<string, unknown>;
  }

  async revoke(did: string, token: string, reason?: string): Promise<{ status: number; body: unknown }> {
    return await this.call("POST", "/revoke", { did, ...(reason ? { reason } : {}) }, token);
  }

  async document(did: string): Promise<DidDocument | null> {
    const id = did.slice("did:pangea:".length);
    const result = await this.call("GET", `/did/pangea/${id}`);
    return result.status === 200 ? (result.body as DidDocument) : null;
  }
}

/** Build the DID document an agent registers: signed by its own assertion key. */
export async function didDocumentForRegistration(
  passport: PassportEnvelope,
  identity: AgentIdentity,
  now: Date = new Date(),
): Promise<DidDocument> {
  const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as C1CoreIdentity;
  if (c1.did !== identity.did) {
    throw new PassportError(`the passport belongs to ${c1.did}, but the key file is for ${identity.did}`);
  }
  return await didDocumentFromC1({
    c1,
    assertionKey: identity.keys.assertion,
    now,
    passportHash: passport.passport_meta.passport_hash,
  });
}

/** A short fingerprint, used in logs and tests. */
export function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 12);
}
