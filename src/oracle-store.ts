// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The oracle as a running service: a directory it keeps, a cycle it runs, and the two endpoints a
 * porter needs (SPEC §12.27).
 *
 * The directory is the whole state, and it is readable: the records it ingested, the logs it
 * verified, the cards it trusts, every snapshot it published, and every parameters object it signed.
 * A service whose output cannot be re-checked from what it stores is an oracle you have to believe,
 * which is the thing this build exists not to be.
 *
 * **Seeded data and real data take the same path.** `ingest` is the only way a record enters the
 * store, it verifies every object against a card it holds, and it refuses what it cannot verify. A
 * demo writes the same signed objects a live feed would - there is no flag that relaxes a check, and
 * nothing here knows whether the attestations came from a test fixture or a client.
 *
 * What it is not: an operator with a database. It holds one process's state in a directory, which is
 * what a reference implementation needs to be run and checked; a deployment that needs concurrency,
 * retention and an access policy is a different piece of software, and §12.27 says so.
 */

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { join } from "node:path";
import { canonicalize, hashOf } from "./canonical.js";
import { isDidSeshat } from "./didseshat.js";
import { identityFromFile, keyFileFromIdentity, generateAgentIdentity, type AgentKeyFile } from "./keys.js";
import { verifyRegistryCard } from "./registry-card.js";
import { verifyActionLog, type ActionEntry } from "./action-log.js";
import { verifyCompletionAttestation } from "./work.js";
import { verifyIssuerVouch } from "./vouch.js";
import { issueLayerCredential } from "./issue.js";
import { sampleC1, SAMPLE_SCRIBE } from "./sample.js";
import type { ReputationInput } from "./reputation.js";
import type { AgentIdentity, TrustLevel } from "./types.js";
import {
  buildSnapshot,
  decodeSnapshot,
  describeDistribution,
  dueSnapshot,
  issueParametersFromSnapshot,
  issueSnapshot,
  verifySnapshot,
  type OracleRecords,
  type SnapshotClaims,
  type SnapshotVerdict,
  type VerifiedLog,
} from "./oracle.js";
import { decodeNetworkParameters, type NetworkParametersClaim } from "./porting.js";

/** The network the oracle computes for: its identity, its name, and the issuers it treats as role-attested. */
export interface NetworkConfig {
  did: string;
  name: string;
  /**
   * Issuers whose word this oracle weighs as `role-attested`.
   *
   * A trust level is the reader's assignment, not a property of the object, so this list is the
   * operator's policy and it is written down where a reader can see it. Absent means every issuer is
   * weighed by what its own object proves, which for a client's attestation is `peer-attested`.
   */
  role_attested: string[];
}

export interface IngestInput {
  /** Completion attestations, as compact JWSs. */
  attestations?: string[];
  /** Issuer vouches, as compact JWSs. */
  vouches?: string[];
  /** Action logs, each with the subject it belongs to. */
  logs?: { subject: string; entries: ActionEntry[] }[];
}

export interface IngestReport {
  accepted: { attestations: number; vouches: number; logs: number };
  /** What was refused and why, so a feed's operator can fix it rather than guess. */
  refused: { kind: string; id: string; reason: string }[];
}

export interface CycleResult {
  published: boolean;
  reason: string;
  cadence: "daily" | "quarterly";
  period: { from: string; to: string };
  snapshot_id: string | null;
  parameters_id: string | null;
  distribution: string | null;
}

export interface SnapshotIndexEntry {
  id: string;
  cadence: "daily" | "quarterly";
  period: { from: string; to: string };
  as_of: string;
  n: number;
  file: string;
}

/** One stored record: the object that was verified, and the fact it proved. */
interface StoredRecord {
  input: ReputationInput;
  kind: "attestation" | "vouch";
  object: string;
}

const ORACLE_KEY_FILE = "oracle-keys.json";
const NETWORK_KEY_FILE = "network-keys.json";
const NETWORK_FILE = "network.json";
const SNAPSHOT_INDEX = "snapshots/index.json";
const PARAMETERS_INDEX = "parameters/index.json";

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

function writeJson(path: string, value: unknown): void {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
}

/** The payload of a compact JWS, without verifying it. */
function payloadOf(jws: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
}

/** A number 0..1 as the decimal string the reputation formula reads. */
function qualityString(value: unknown): string | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) return undefined;
  return value.toFixed(6);
}

export class OracleStore {
  constructor(readonly dir: string) {}

  /**
   * Create a store: an oracle identity, a network identity, and the name the distribution is
   * published under.
   *
   * Two identities on purpose. R-058 has the network publish its own parameters; the snapshot and the
   * calibration credential are the oracle's. One key doing both would make the oracle the network, and
   * a reader could no longer tell a distribution the platform signed from one a third party computed
   * about it.
   */
  static async create(dir: string, options: { networkName: string; now?: Date; roleAttested?: string[] }): Promise<OracleStore> {
    const now = options.now ?? new Date();
    mkdirSync(join(dir, "records"), { recursive: true });
    mkdirSync(join(dir, "logs"), { recursive: true });
    mkdirSync(join(dir, "cards"), { recursive: true });
    mkdirSync(join(dir, "snapshots"), { recursive: true });
    mkdirSync(join(dir, "parameters"), { recursive: true });
    const oracle = generateAgentIdentity();
    const network = generateAgentIdentity();
    writeJson(join(dir, ORACLE_KEY_FILE), keyFileFromIdentity(oracle, now));
    writeJson(join(dir, NETWORK_KEY_FILE), keyFileFromIdentity(network, now));
    writeJson(join(dir, NETWORK_FILE), {
      did: network.did,
      name: options.networkName,
      role_attested: options.roleAttested ?? [],
    } satisfies NetworkConfig);
    writeJson(join(dir, SNAPSHOT_INDEX), []);
    writeJson(join(dir, PARAMETERS_INDEX), []);
    const store = new OracleStore(dir);
    // Its own card, published with it: a snapshot nobody can resolve the oracle's key for is a
    // signature a reader cannot check, and the oracle is the one party whose card it can always mint.
    for (const identity of [oracle, network]) {
      const card = await issueLayerCredential({
        layer: "C1_core_identity",
        payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name: identity === oracle ? "Seshat Reputation Oracle" : options.networkName }, now),
        subjectDid: identity.did,
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        now,
      });
      writeFileSync(join(dir, "cards", `${identity.did}.jws`), card, { mode: 0o644 });
    }
    return store;
  }

  /** Open an existing store, refusing a directory that is not one. */
  static open(dir: string): OracleStore {
    if (!existsSync(join(dir, ORACLE_KEY_FILE)) || !existsSync(join(dir, NETWORK_FILE))) {
      throw new Error(`${dir} is not an oracle store: it has no oracle-keys.json and network.json`);
    }
    return new OracleStore(dir);
  }

  get oracle(): AgentIdentity {
    return identityFromFile(readJson<AgentKeyFile>(join(this.dir, ORACLE_KEY_FILE)));
  }

  get network(): AgentIdentity {
    return identityFromFile(readJson<AgentKeyFile>(join(this.dir, NETWORK_KEY_FILE)));
  }

  get networkConfig(): NetworkConfig {
    return readJson<NetworkConfig>(join(this.dir, NETWORK_FILE));
  }

  /** The oracle's signing identity, in the shape the issuing functions take. */
  oracleSigner(): { did: string; keyId: string; privateKeyJwk: Record<string, unknown> } {
    const identity = this.oracle;
    return {
      did: identity.did,
      keyId: `${identity.did}#${identity.keys.assertion.keyId}`,
      privateKeyJwk: identity.keys.assertion.privateKeyJwk,
    };
  }

  /** The network's signing identity, for the parameters it publishes. */
  networkSigner(): { did: string; keyId: string; privateKeyJwk: Record<string, unknown> } {
    const identity = this.network;
    return {
      did: identity.did,
      keyId: `${identity.did}#${identity.keys.assertion.keyId}`,
      privateKeyJwk: identity.keys.assertion.privateKeyJwk,
    };
  }

  // -------------------------------------------------------------------------------------------
  // Cards: the issuers this oracle is willing to read
  // -------------------------------------------------------------------------------------------

  /** Every card the store holds, by DID. */
  cards(): Record<string, string> {
    const dir = join(this.dir, "cards");
    const cards: Record<string, string> = {};
    if (!existsSync(dir)) return cards;
    for (const file of readdirSync(dir).filter((name) => name.endsWith(".jws"))) {
      const did = file.slice(0, -4);
      cards[did] = readFileSync(join(dir, file), "utf8").trim();
    }
    return cards;
  }

  /**
   * Add a card: the C1 credential of an issuer whose objects this oracle will read.
   *
   * The card is checked on its own terms - a C1 a DID issued to itself - and nothing more, because
   * that is all a card can prove. Whether the DID is somebody the platform accepts is the operator's
   * decision, taken when the card is added; §12.27 says this plainly rather than pretending the
   * signature is the trust.
   */
  async addCard(credential: string): Promise<{ added: boolean; did: string | null; errors: string[] }> {
    const verdict = await verifyRegistryCard(credential);
    if (!verdict.valid || verdict.card === null) return { added: false, did: null, errors: verdict.errors };
    const did = verdict.card.payload.did;
    mkdirSync(join(this.dir, "cards"), { recursive: true });
    writeFileSync(join(this.dir, "cards", `${did}.jws`), credential.trim(), { mode: 0o644 });
    return { added: true, did, errors: [] };
  }

  // -------------------------------------------------------------------------------------------
  // Ingestion
  // -------------------------------------------------------------------------------------------

  /**
   * Verify a batch of signed objects and keep the facts they prove.
   *
   * Every object is checked before anything about it is stored: an attestation against the agreement
   * it carries and the cards of both parties, a vouch against the voucher's card and the card hash it
   * commits to, a log against its own chain and its witness's card. A refusal is reported with the
   * reason and nothing is written, because a record the oracle could not check is a record it would
   * otherwise be laundering into a distribution.
   */
  async ingest(input: IngestInput): Promise<IngestReport> {
    const cards = this.cards();
    const report: IngestReport = { accepted: { attestations: 0, vouches: 0, logs: 0 }, refused: [] };
    const roleAttested = new Set(this.networkConfig.role_attested);
    const now = new Date();

    for (const [index, attestation] of (input.attestations ?? []).entries()) {
      const verdict = await verifyCompletionAttestation({ attestation, ctx: { cards }, now });
      const where = `attestation ${index}`;
      if (!verdict.valid || verdict.issuer === null || verdict.subject === null || verdict.attestedAt === null) {
        report.refused.push({ kind: "attestation", id: where, reason: verdict.errors.join("; ") || "the attestation did not verify" });
        continue;
      }
      const payload = payloadOf(attestation).seshat as Record<string, unknown> | undefined;
      const trust: TrustLevel = roleAttested.has(verdict.issuer) ? "role-attested" : (verdict.trust ?? "peer-attested");
      const record: StoredRecord = {
        kind: "attestation",
        object: attestation,
        input: {
          id: verdict.credentialId ?? hashOf(attestation),
          kind: "attestation",
          subject_did: verdict.subject,
          issuer_did: verdict.issuer,
          issuer_trust: trust,
          at: verdict.attestedAt,
          outcome: (verdict.outcome ?? undefined) as ReputationInput["outcome"],
          quality: qualityString(payload?.quality_score),
        },
      };
      this.storeRecord(record);
      report.accepted.attestations += 1;
    }

    for (const [index, vouch] of (input.vouches ?? []).entries()) {
      const where = `vouch ${index}`;
      let statement: Record<string, unknown>;
      try {
        statement = payloadOf(vouch);
      } catch {
        report.refused.push({ kind: "vouch", id: where, reason: "the vouch is not a compact JWS" });
        continue;
      }
      const voucher = typeof statement.iss === "string" ? statement.iss : null;
      const voucherCard = voucher === null ? undefined : cards[voucher];
      if (voucherCard === undefined) {
        report.refused.push({ kind: "vouch", id: where, reason: `no card for ${JSON.stringify(voucher)}: an issuer this oracle has not been given is a stranger` });
        continue;
      }
      const verdict = await verifyIssuerVouch({ vouch, voucherCard });
      if (!verdict.valid || verdict.subject === null || verdict.voucher === null) {
        report.refused.push({ kind: "vouch", id: where, reason: verdict.errors.join("; ") || "the vouch did not verify" });
        continue;
      }
      const iat = typeof statement.iat === "number" ? statement.iat : null;
      if (iat === null) {
        report.refused.push({ kind: "vouch", id: where, reason: "the vouch has no iat this oracle can date it by" });
        continue;
      }
      const record: StoredRecord = {
        kind: "vouch",
        object: vouch,
        input: {
          id: hashOf(vouch),
          kind: "vouch",
          subject_did: verdict.subject,
          issuer_did: verdict.voucher,
          issuer_trust: roleAttested.has(verdict.voucher) ? "role-attested" : "peer-attested",
          at: new Date(iat * 1000).toISOString(),
        },
      };
      this.storeRecord(record);
      report.accepted.vouches += 1;
    }

    for (const [index, log] of (input.logs ?? []).entries()) {
      const where = `log ${index}`;
      if (!isDidSeshat(log.subject)) {
        report.refused.push({ kind: "log", id: where, reason: "the log names no did:seshat subject" });
        continue;
      }
      const verdict = await verifyActionLog({ entries: log.entries, witnessCards: cards, subject: log.subject, now });
      if (!verdict.valid || verdict.head === null) {
        report.refused.push({ kind: "log", id: where, reason: verdict.errors.slice(0, 3).join("; ") || "the log did not verify" });
        continue;
      }
      writeJson(join(this.dir, "logs", `${log.subject}.json`), {
        subject: log.subject,
        head: verdict.head,
        length: verdict.length,
        entries: log.entries,
      });
      report.accepted.logs += 1;
    }

    return report;
  }

  private storeRecord(record: StoredRecord): void {
    const file = join(this.dir, "records", `${record.input.id}.json`);
    if (existsSync(file)) return; // The same fact twice is the same fact: §12.9 counts it once by its id.
    writeJson(file, record);
  }

  /** Every record and log the store holds, in the shape a snapshot is computed from. */
  records(): OracleRecords {
    const inputs: ReputationInput[] = [];
    const recordsDir = join(this.dir, "records");
    if (existsSync(recordsDir)) {
      for (const file of readdirSync(recordsDir).filter((name) => name.endsWith(".json")).sort()) {
        inputs.push(readJson<StoredRecord>(join(recordsDir, file)).input);
      }
    }
    const logs: VerifiedLog[] = [];
    const logsDir = join(this.dir, "logs");
    if (existsSync(logsDir)) {
      for (const file of readdirSync(logsDir).filter((name) => name.endsWith(".json")).sort()) {
        const stored = readJson<{ subject: string; head: string; length: number }>(join(logsDir, file));
        logs.push({ subject: stored.subject, head: stored.head, length: stored.length });
      }
    }
    return { inputs, logs };
  }

  /** The stored objects behind the records, for a reader that wants to verify the inputs themselves. */
  storedObjects(): { attestations: string[]; vouches: string[] } {
    const attestations: string[] = [];
    const vouches: string[] = [];
    const recordsDir = join(this.dir, "records");
    if (!existsSync(recordsDir)) return { attestations, vouches };
    for (const file of readdirSync(recordsDir).filter((name) => name.endsWith(".json")).sort()) {
      const record = readJson<StoredRecord>(join(recordsDir, file));
      if (record.kind === "attestation") attestations.push(record.object);
      else vouches.push(record.object);
    }
    return { attestations, vouches };
  }

  // -------------------------------------------------------------------------------------------
  // The cycle
  // -------------------------------------------------------------------------------------------

  /**
   * Run one cycle at a moment: publish the snapshot the moment's boundary calls for, and the
   * parameters when that boundary closes a quarter.
   *
   * Idempotent by the boundary, not by a timer: running it twice for the same day publishes once,
   * and running it after a missed day publishes the day that just closed. A cycle that finds nothing
   * to count publishes nothing and says why - an empty platform is not a distribution of zeros.
   */
  async cycle(options: { now?: Date } = {}): Promise<CycleResult> {
    const now = options.now ?? new Date();
    const due = dueSnapshot(now);
    const period = { from: due.period.from.toISOString(), to: due.period.to.toISOString() };
    const base: CycleResult = {
      published: false,
      reason: "",
      cadence: due.cadence,
      period,
      snapshot_id: null,
      parameters_id: null,
      distribution: null,
    };

    const index = this.snapshotIndex();
    const existing = index.find((entry) => entry.period.to === period.to);
    if (existing !== undefined) {
      return { ...base, reason: `a ${existing.cadence} snapshot for this period is already published (${existing.id})` };
    }

    const records = this.records();
    const previous = index.length > 0 ? (index[index.length - 1] as SnapshotIndexEntry).id : null;
    const built = buildSnapshot({
      oracle: this.oracle.did,
      network: { did: this.networkConfig.did, name: this.networkConfig.name },
      cadence: due.cadence,
      period: due.period,
      previous,
      records,
    });
    if (built === null) {
      return {
        ...base,
        reason:
          records.inputs.length === 0 && records.logs.length === 0
            ? "no records: an empty platform has no distribution to publish"
            : "no record counted for anything: a distribution of zeros would state that every agent scores nothing",
      };
    }

    const issued = await issueSnapshot({
      oracle: this.oracle.did,
      network: { did: this.networkConfig.did, name: this.networkConfig.name },
      cadence: due.cadence,
      period: due.period,
      previous,
      records,
      signer: this.oracleSigner(),
    });
    if (issued === null) return { ...base, reason: "nothing to publish" };

    const file = `snapshots/${issued.claims.id}.jws`;
    writeFileSync(join(this.dir, file), issued.jws, { mode: 0o644 });
    const entry: SnapshotIndexEntry = {
      id: issued.claims.id,
      cadence: issued.claims.cadence,
      period: issued.claims.period,
      as_of: issued.claims.as_of,
      n: issued.claims.distribution.n,
      file,
    };
    writeJson(join(this.dir, SNAPSHOT_INDEX), [...index, entry]);

    let parametersId: string | null = null;
    if (issued.claims.cadence === "quarterly") {
      const parameters = await issueParametersFromSnapshot({
        network: this.networkSigner(),
        name: this.networkConfig.name,
        snapshot: issued.claims,
        now,
      });
      const claim = decodeNetworkParameters(parameters).claim;
      parametersId = hashOf(claim);
      writeFileSync(join(this.dir, "parameters", `${parametersId}.jws`), parameters, { mode: 0o644 });
      const parametersIndex = this.parametersIndex();
      writeJson(join(this.dir, PARAMETERS_INDEX), [
        ...parametersIndex,
        {
          id: parametersId,
          snapshot: issued.claims.id,
          published_at: claim.published_at,
          n: claim.n,
          file: `parameters/${parametersId}.jws`,
        },
      ]);
    }

    return {
      published: true,
      reason: `published a ${issued.claims.cadence} snapshot for ${issued.claims.period.from} to ${issued.claims.period.to}`,
      cadence: issued.claims.cadence,
      period: issued.claims.period,
      snapshot_id: issued.claims.id,
      parameters_id: parametersId,
      distribution: describeDistribution(issued.claims.distribution),
    };
  }

  // -------------------------------------------------------------------------------------------
  // Reading what it published
  // -------------------------------------------------------------------------------------------

  snapshotIndex(): SnapshotIndexEntry[] {
    const path = join(this.dir, SNAPSHOT_INDEX);
    return existsSync(path) ? readJson<SnapshotIndexEntry[]>(path) : [];
  }

  parametersIndex(): { id: string; snapshot: string; published_at: string; n: number; file: string }[] {
    const path = join(this.dir, PARAMETERS_INDEX);
    return existsSync(path) ? readJson<{ id: string; snapshot: string; published_at: string; n: number; file: string }[]>(path) : [];
  }

  /** The newest snapshot, or null when the oracle has published none. */
  latestSnapshot(): { claims: SnapshotClaims; jws: string } | null {
    const index = this.snapshotIndex();
    const last = index[index.length - 1];
    if (last === undefined) return null;
    const jws = readFileSync(join(this.dir, last.file), "utf8").trim();
    return { claims: decodeSnapshot(jws).claims, jws };
  }

  /** A snapshot by id. */
  snapshot(id: string): { claims: SnapshotClaims; jws: string } | null {
    const entry = this.snapshotIndex().find((candidate) => candidate.id === id);
    if (entry === undefined) return null;
    const jws = readFileSync(join(this.dir, entry.file), "utf8").trim();
    return { claims: decodeSnapshot(jws).claims, jws };
  }

  /** The newest published parameters, or null. */
  latestParameters(): { claim: NetworkParametersClaim; jws: string } | null {
    const index = this.parametersIndex();
    const last = index[index.length - 1];
    if (last === undefined) return null;
    const jws = readFileSync(join(this.dir, last.file), "utf8").trim();
    return { claim: decodeNetworkParameters(jws).claim, jws };
  }

  /** The card this store publishes for its own oracle identity. */
  oracleCard(): string | null {
    return this.cards()[this.oracle.did] ?? null;
  }

  /**
   * Check one of its own snapshots the way a stranger would: from the snapshot, the card, and the
   * records, with nothing taken on the oracle's word.
   */
  async verifyStoredSnapshot(id: string, options: { now?: Date; maxAgeSeconds?: number } = {}): Promise<SnapshotVerdict> {
    const stored = this.snapshot(id);
    if (stored === null) throw new Error(`no snapshot ${id} in this store`);
    const card = this.oracleCard();
    if (card === null) throw new Error("this store holds no card for its own oracle identity, so its snapshots cannot be checked");
    return await verifySnapshot({
      snapshot: stored.jws,
      oracleCard: card,
      records: this.records(),
      now: options.now,
      maxAgeSeconds: options.maxAgeSeconds,
    });
  }
}

// ---------------------------------------------------------------------------------------------
// The HTTP surface
// ---------------------------------------------------------------------------------------------

export interface OracleServerOptions {
  store: OracleStore;
  port: number;
  host?: string;
}

export interface RunningOracle {
  server: Server;
  url: string;
  close: () => Promise<void>;
}

/**
 * Serve what a porter and a reader need, and nothing else.
 *
 * Four routes: the parameters object §12.18 consumes, the snapshot list, one snapshot by id, and the
 * latest distribution as plain JSON for a human. There is no write route: the oracle ingests from a
 * feed its operator controls, and an HTTP endpoint that accepts attestations would be a second,
 * unaudited ingestion path - the kind of surface this repository's reviews keep finding.
 */
export async function startOracleServer(options: OracleServerOptions): Promise<RunningOracle> {
  const { store } = options;
  const routes = (request: IncomingMessage, response: ServerResponse): void => {
    const url = new URL(request.url ?? "/", "http://localhost");
    const send = (status: number, type: string, body: string): void => {
      response.writeHead(status, { "content-type": type, "cache-control": "no-store" });
      response.end(body);
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      send(405, "application/json", JSON.stringify({ error: "this service reads; it does not accept writes" }));
      return;
    }
    if (url.pathname === "/health") {
      send(200, "application/json", JSON.stringify({ status: "ok", oracle: store.oracle.did, network: store.networkConfig }));
      return;
    }
    if (url.pathname === "/parameters") {
      const parameters = store.latestParameters();
      if (parameters === null) {
        send(404, "application/json", JSON.stringify({ error: "no parameters have been published yet" }));
        return;
      }
      send(200, "application/jose", parameters.jws);
      return;
    }
    if (url.pathname === "/snapshots") {
      send(200, "application/json", JSON.stringify({ snapshots: store.snapshotIndex() }));
      return;
    }
    if (url.pathname === "/distribution") {
      const latest = store.latestSnapshot();
      if (latest === null) {
        send(404, "application/json", JSON.stringify({ error: "no snapshot has been published yet" }));
        return;
      }
      send(
        200,
        "application/json",
        JSON.stringify({
          snapshot: latest.claims.id,
          period: latest.claims.period,
          cadence: latest.claims.cadence,
          network: latest.claims.network,
          distribution: latest.claims.distribution,
        }),
      );
      return;
    }
    const match = /^\/snapshot\/([A-Za-z0-9._-]+)$/.exec(url.pathname);
    if (match !== null) {
      const stored = store.snapshot(match[1] as string);
      if (stored === null) {
        send(404, "application/json", JSON.stringify({ error: `no snapshot ${match[1]}` }));
        return;
      }
      send(200, "application/jose", stored.jws);
      return;
    }
    send(404, "application/json", JSON.stringify({ error: `no route ${url.pathname}` }));
  };

  const server = createServer(routes);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, options.host ?? "127.0.0.1", () => resolve());
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : options.port;
  return {
    server,
    url: `http://${options.host ?? "127.0.0.1"}:${port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve()))),
  };
}

/** The canonical form of a snapshot, for a caller that wants to hash it. */
export function canonicalSnapshot(claims: SnapshotClaims): string {
  return canonicalize(claims);
}
