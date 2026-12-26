// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { duplicateMemberName } from "./canonical.js";
import { discoveryViewProblem, verifyDiscoveryClaim, type DiscoveryClaimStatus } from "./did-discovery.js";
import { checkDiscoveryDeadline, DiscoveryDeadlineExceeded } from "./discovery-deadline.js";
import { isDidSeshat } from "./didseshat.js";
import { methodSpecificId } from "./didresolver.js";
import { parseRegistryEndpoint, RegistryDirectory, type RegistryEndpoint } from "./federation.js";
import type { HttpResponse } from "./http.js";
import { PassportError } from "./issue.js";

interface DiscoveryArguments {
  positional: string[];
  flags: ReadonlyMap<string, string | true>;
}

export interface DiscoveryCommandOptions {
  did: string;
  anchors: RegistryEndpoint[];
  localOrigins: Set<string>;
  maxChainDepth?: number;
  caPath?: string;
  json: boolean;
}

/** Normalize and validate a base URL without allowing URL fields to be mistaken for credentials. */
function registryBase(value: string): URL {
  const url = new URL(value);
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || /[?#]/.test(value)) {
    throw new PassportError("a discovery registry URL must be HTTP(S) without credentials, a query, or a fragment");
  }
  return url;
}

export function parseDiscoveryCommand(args: DiscoveryArguments, shouldStop?: () => boolean): DiscoveryCommandOptions {
  if (args.positional.length !== 1 || !isDidSeshat(args.positional[0])) {
    throw new PassportError("did discover needs one exact did:seshat identifier (64 lowercase hex characters)");
  }
  const checkpoint = () => checkDiscoveryDeadline(shouldStop);
  checkpoint();
  // `allow-local-registries` is the door a local endpoint needs (F1: a registry address is refused by default).
  const allowed = new Set(["registry", "allow-local", "allow-local-registries", "max-chain-depth", "ca", "json"]);
  for (const name of args.flags.keys()) {
    checkpoint();
    if (!allowed.has(name)) throw new PassportError(`did discover does not accept --${name}`);
  }
  const flag = (name: string): string | undefined => {
    const value = args.flags.get(name);
    if (value === undefined) return undefined;
    if (typeof value !== "string" || !value.trim()) throw new PassportError(`--${name} needs a value`);
    return value;
  };
  const csv = (value: string): string[] => {
    const entries = value.split(",").map((part) => { checkpoint(); return part.trim(); });
    if (entries.includes("")) throw new PassportError("a discovery list cannot contain an empty entry");
    return entries;
  };
  const configured = flag("registry");
  if (configured === undefined) throw new PassportError("did discover requires --registry <did@url>[,<did@url>...]");
  const anchors = new Map<string, RegistryEndpoint>();
  for (const spec of csv(configured)) {
    checkpoint();
    const endpoint = parseRegistryEndpoint(spec);
    const url = registryBase(endpoint.url).href.replace(/\/+$/, "");
    const previous = anchors.get(endpoint.did);
    if (previous && previous.url !== url) throw new PassportError(`${endpoint.did}: conflicting configured registry endpoints`);
    anchors.set(endpoint.did, { ...endpoint, url });
  }
  const localOrigins = new Set<string>();
  const local = flag("allow-local");
  if (local !== undefined) {
    const origins = new Set<string>();
    for (const anchor of anchors.values()) { checkpoint(); origins.add(new URL(anchor.url).origin); }
    for (const spec of csv(local)) {
      checkpoint();
      const url = registryBase(spec);
      if (url.pathname !== "/" || !origins.has(url.origin)) {
        throw new PassportError("--allow-local names an exact origin that is already configured in --registry");
      }
      localOrigins.add(url.origin);
    }
  }
  for (const anchor of anchors.values()) {
    checkpoint();
    const url = new URL(anchor.url);
    if (url.protocol !== "https:" && !localOrigins.has(url.origin)) {
      throw new PassportError("discovery requires HTTPS unless an explicitly configured origin is allowed with --allow-local");
    }
  }
  const explicitDepth = flag("max-chain-depth");
  const maxChainDepth = explicitDepth === undefined ? undefined : Number(explicitDepth);
  if (explicitDepth !== undefined && (!/^\d+$/.test(explicitDepth) || !Number.isSafeInteger(maxChainDepth))) {
    throw new PassportError("--max-chain-depth needs a non-negative safe integer");
  }
  const caPath = flag("ca");
  const json = args.flags.get("json");
  if (json !== undefined && json !== true && json !== "true") throw new PassportError("--json does not take a value");
  checkpoint();
  return {
    did: args.positional[0], anchors: [...anchors.values()], localOrigins,
    ...(maxChainDepth === undefined ? {} : { maxChainDepth }),
    ...(caPath === undefined ? {} : { caPath }),
    json: json !== undefined,
  };
}

type ReadPath = "/card" | "/trustlist" | "/ready" | `/registry/${string}` | `/card/${string}` | `/did/seshat/${string}`;
/** Only called at a reached endpoint, with a path determined by the lookup, never by a response. */
export type DiscoveryReader = (endpoint: RegistryEndpoint, path: ReadPath, accept: string) => Promise<HttpResponse>;

export interface DiscoveryCandidate {
  registry: string;
  endpoint: string;
  path: string[];
  reportedStatus: DiscoveryClaimStatus;
  verified: boolean;
  problems: string[];
  /** Replica view, when every read matched the ready checkpoint labels. */
  replicaView: { epoch: number; revision: number; treeSize: number; root: string; checkpointIat: number } | null;
}

export interface DiscoveryReads {
  did: string;
  candidates: DiscoveryCandidate[];
  registriesAttempted: number;
  registriesWithNoRecord: string[];
  problems: string[];
}

function jsonRecord(response: HttpResponse, label: string): Record<string, unknown> {
  let value: unknown;
  try { value = JSON.parse(response.body); } catch { throw new PassportError(`${label} did not answer with JSON`); }
  if (value === null || typeof value !== "object" || Array.isArray(value) || duplicateMemberName(response.body) !== null) {
    throw new PassportError(`${label} did not answer with an unambiguous JSON object`);
  }
  return value as Record<string, unknown>;
}

/**
 * Collect exact-DID evidence using an explicitly supplied reader. This is not an outcome, and a
 * single verified claim here is not a promise that the walk finished or that it is unique.
 */
export async function collectDiscoveryReads(input: {
  did: string;
  directory: RegistryDirectory;
  read: DiscoveryReader;
  maxRegistries: number;
  now?: Date;
  shouldStop?: () => boolean;
}): Promise<DiscoveryReads> {
  const { did } = input;
  const checkpoint = () => checkDiscoveryDeadline(input.shouldStop);
  const read: DiscoveryReader = async (...args) => {
    checkpoint();
    const response = await input.read(...args);
    checkpoint();
    return response;
  };
  if (!isDidSeshat(did)) throw new PassportError("discovery needs one exact did:seshat identifier");
  const scope = await input.directory.walkScope(async (endpoint, path) => {
    const response = await read(endpoint, path, path === "/card" ? "application/json" : "application/vc+jwt, text/plain");
    return { status: response.status, text: response.body };
  }, input.maxRegistries, input.shouldStop);
  const report: DiscoveryReads = {
    did, candidates: [], registriesAttempted: scope.attempted, registriesWithNoRecord: [], problems: [...scope.errors],
  };
  const encoded = encodeURIComponent(did);
  for (const path of scope.paths) {
    const endpoint = path.at(-1) as RegistryEndpoint;
    let candidate: DiscoveryCandidate | null = null;
    try {
      checkpoint();
      const readyRead = await read(endpoint, "/ready", "application/json");
      const readiness = jsonRecord(readyRead, "/ready");
      checkpoint();
      const checkView = (reads: HttpResponse[]): void => {
        const problem = discoveryViewProblem({ registry: endpoint.did, readinessStatus: readyRead.status,
          readiness, readinessHeaders: readyRead.headers, reads: reads.map((response) => response.headers) });
        if (problem !== null) throw new PassportError(problem);
      };
      checkView([]);
      const recordRead = await read(endpoint, `/registry/${encoded}`, "application/json");
      if (recordRead.status !== 200 && recordRead.status !== 404) throw new PassportError(`/registry/<did> answered ${recordRead.status}`);
      const record = jsonRecord(recordRead, "/registry/<did>");
      checkpoint();
      if (recordRead.status === 404) {
        checkView([recordRead]);
        if (record.error !== "notFound" || record.did !== did) throw new PassportError("the 404 did not identify an exact-DID miss");
        report.registriesWithNoRecord.push(endpoint.did);
        continue;
      }
      if (record.did !== did || record.home_registry !== endpoint.did) {
        throw new PassportError("the record does not claim this reached registry as the home of the exact DID");
      }
      const reportedStatus = record.deactivated === true ? "deactivated" : record.revoked === true ? "revoked"
        : record.deactivated === false && record.revoked === false ? "active" : "unknown";
      candidate = { registry: endpoint.did, endpoint: endpoint.url, path: path.map((entry) => entry.did),
        reportedStatus, verified: false, problems: [], replicaView: null };
      report.candidates.push(candidate);
      checkView([recordRead]);
      const card = await read(endpoint, `/card/${encoded}`, "application/json");
      if (card.status !== 200) throw new PassportError(`/card/<did> answered ${card.status}`);
      const resolution = await read(endpoint, `/did/seshat/${methodSpecificId(did)}`, "application/did-resolution+json");
      if (resolution.status !== 200) throw new PassportError(`/did/seshat/<id> answered ${resolution.status}`);
      checkView([recordRead, card, resolution]);
      if (readiness.replica_of !== undefined) {
        // checkView verified every field and its exact header representation above.
        const serving = readiness.serving as { epoch: number; revision: number; tree_size: number; root: string };
        candidate.replicaView = { epoch: serving.epoch, revision: serving.revision, treeSize: serving.tree_size,
          root: serving.root, checkpointIat: Number(readyRead.headers["x-checkpoint-iat"]) };
      }
      const cardJson = jsonRecord(card, "/card/<did>");
      checkpoint();
      const resolvedJson = jsonRecord(resolution, "/did/seshat/<id>");
      checkpoint();
      const verdict = await verifyDiscoveryClaim({ did, registry: endpoint.did, record,
        card: cardJson, resolution: resolvedJson, shouldStop: input.shouldStop,
        ...(input.now === undefined ? {} : { now: input.now }) });
      checkpoint();
      candidate.verified = verdict.verified;
      candidate.problems = verdict.errors;
      report.problems.push(...verdict.errors.map((error) => `${endpoint.did}: ${error}`));
    } catch (error) {
      const detail = error instanceof Error ? error.message : "could not check the registry";
      candidate?.problems.push(detail);
      report.problems.push(`${endpoint.did}: ${detail}`);
      if (error instanceof DiscoveryDeadlineExceeded || input.shouldStop?.()) break;
    }
  }
  return report;
}
