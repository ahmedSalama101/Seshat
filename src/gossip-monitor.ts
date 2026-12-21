// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { join } from "node:path";
import { isDidSeshat, publicJwkFromMultibase, roleOfFragment } from "./didseshat.js";
import { GossipStore, PULLER_PAGE_MAX_BYTES } from "./gossip-store.js";
import { spendFetch, type FetchBudget } from "./log.js";
import { signGossipEquivocationReport, signGossipHeadReport, type GossipPeerKey } from "./gossip.js";
import type { EquivocationProof } from "./log.js";
import { httpRequest, isLoopbackAddress } from "./http.js";
import { PassportError } from "./issue.js";
import { consumePersistedNonce, signRequest, verifyRequestSignature } from "./registry-auth.js";
import { withRegistryDirectoryLock } from "./registry.js";
import type { AgentIdentity } from "./types.js";

export const GOSSIP_HEADS_PATH = "/gossip/heads";
const PAGE_LIMIT = 50;
const MAX_PAGES_PER_PEER = 5;
/**
 * How many outbound requests one sweep may make, across every registry and every peer.
 *
 * A peer can send a page of proofs, and every proof costs up to four requests to check: a card and
 * a registry record for each of two claims. Without a shared budget one peer's page can spend a
 * whole sweep and the peers after it in the loop are simply not read.
 */
const MAX_FETCHES_PER_SWEEP = 128;

export interface GossipEndpoint extends GossipPeerKey { url: string }
export interface GossipWatch {
  did: string;
  url: string;
  /** Independently obtained registry card. No card means observation only. */
  registryCard?: string;
}

export interface GossipMonitorOptions {
  dir: string;
  identity: AgentIdentity;
  peers: GossipEndpoint[];
  watch: GossipWatch[];
  host?: string;
  port?: number;
  /** Polling starts after this interval. Explicit sync remains available without waiting. */
  pollSeconds?: number;
  timeoutMs?: number;
  ca?: string | string[];
  tls?: { cert: string | Buffer; key: string | Buffer };
  now?: () => Date;
  onNotice?: (notice: { source: string; kind: "error" | "conflict" | "proof"; detail: string }) => void;
  /**
   * Serve held equivocation proofs to configured peers. On by default, because the value of a proof
   * is that it travels without anyone asking; an operator can turn it off and hand proofs on
   * deliberately instead.
   */
  shareProofs?: boolean;
  /** How many outbound requests one sweep may make. Defaults to 128. */
  maxFetchesPerSweep?: number;
}

function configuredOrigin(url: string, credentials: boolean): string {
  const parsed = new URL(url);
  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password ||
      parsed.pathname !== "/" || parsed.search || parsed.hash) throw new PassportError("monitor URLs must be HTTP(S) origins without credentials or a path");
  // Use the original spelling as well: URL normalization accepts numeric IPv4 aliases.
  const literal = /^http:\/\/(?:\[([^\]]+)\]|([^:/?#]+))(?=[:/?#]|$)/i.exec(url);
  if (credentials && parsed.protocol !== "https:" && (!literal || !isLoopbackAddress(literal[1] ?? literal[2] ?? ""))) {
    throw new PassportError("a configured peer requires HTTPS except on literal loopback");
  }
  return parsed.origin;
}

/**
 * A card fetcher for proof authorisation: the DID's card, from the registry that speaks for it.
 *
 * A proof counts only when the DID's own key authorised both registrations, so this reads the
 * record the home registry publishes rather than trusting the proof's own claim. A registry this
 * monitor does not watch answers nothing, and a failed fetch is a null card, which refuses the
 * proof instead of accepting it unverified.
 */
function homeCardFetcher(
  watches: ReadonlyMap<string, GossipWatch>,
  options: { timeoutMs?: number; ca?: string | string[]; budget?: FetchBudget },
): (subject: string) => (home: string) => Promise<string | null> {
  const transport = { maxRedirects: 0, timeoutMs: options.timeoutMs ?? 5000, ca: options.ca };
  return (subject: string) => async (home: string): Promise<string | null> => {
    const watch = watches.get(home);
    if (!watch) return null;
    if (!spendFetch(options.budget)) return null;
    try {
      const response = await httpRequest(`${watch.url}/registry/${subject}`, { ...transport, maxBytes: 512 * 1024 });
      if (response.status !== 200) return null;
      const record = JSON.parse(response.body) as { c1_credential?: unknown };
      return typeof record.c1_credential === "string" ? record.c1_credential : null;
    } catch {
      return null;
    }
  };
}

function reply(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}

async function publicationBody(request: IncomingMessage): Promise<{ reports?: unknown; proofs?: unknown }> {
  const maxBytes = 64 * 1024;
  if (Number(request.headers["content-length"]) > maxBytes) throw new PassportError("gossip publication is too large");
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buffer.length;
    if (bytes > maxBytes) throw new PassportError("gossip publication is too large");
    chunks.push(buffer);
  }
  const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { reports?: unknown; proofs?: unknown } | null;
  if (parsed === null || typeof parsed !== "object" || Object.keys(parsed).length !== 1 ||
      (!Object.hasOwn(parsed, "reports") && !Object.hasOwn(parsed, "proofs"))) {
    throw new PassportError("a publication must carry one report pair or one proof");
  }
  return parsed;
}

/** Explicitly send one existing, independently verified conflict to one configured peer. */
export async function publishGossipConflict(options: Pick<GossipMonitorOptions, "dir" | "identity" | "peers" | "watch" | "ca" | "timeoutMs" | "now"> & {
  publishConflict: boolean;
  peerDid: string;
  registry: string;
  treeSize: number;
}): Promise<void> {
  if (options.publishConflict !== true) throw new PassportError("publishing needs explicit operator approval for this conflict");
  if (!Number.isSafeInteger(options.treeSize) || options.treeSize < 0) throw new PassportError("invalid tree size");
  const peer = options.peers.find((entry) => entry.did === options.peerDid);
  const watch = options.watch.find((entry) => entry.did === options.registry);
  if (!peer || options.peers.filter((entry) => entry.did === options.peerDid).length !== 1 || peer.did === options.identity.did) {
    throw new PassportError("publication requires one specified configured peer");
  }
  if (!watch || typeof watch.registryCard !== "string") throw new PassportError("publication requires an independent registry anchor");
  const origin = configuredOrigin(peer.url, true);
  const key = options.identity.keys.verification;
  const store = new GossipStore({ dir: options.dir, observer: { did: options.identity.did, keyId: key.keyId,
    publicKeyMultibase: key.publicKeyMultibase }, peers: new Map(options.peers.map((entry) => [entry.did, entry])),
    watch: new Map(options.watch.map((entry) => [entry.did, entry.registryCard ?? null])) });
  const held = store.conflicts().find((entry) => entry.registry === options.registry && entry.tree_size === options.treeSize);
  if (!held || held.reports.length < 2) throw new PassportError("no such local split-view evidence");
  const observedAt = new Date(held.detected_at);
  // Share only the public signed heads. Re-sign the report as this monitor's own observation of
  // the held evidence; never relay the original peer's identity, report or timestamp.
  const reports = await Promise.all(held.reports.slice(0, 2).map(({ head }) => signGossipHeadReport({
    observer: options.identity, head, observedAt, registryCard: watch.registryCard,
  })));
  if (reports[0]!.registry !== options.registry || reports.some((report) => report.tree_size !== options.treeSize || report.registry !== options.registry) ||
      reports[0]!.root === reports[1]!.root) throw new PassportError("held evidence does not describe the requested conflict");
  const body = { reports };
  const now = options.now?.() ?? new Date();
  const authorization = await signRequest({ method: "POST", path: GOSSIP_HEADS_PATH, query: "", body,
    registry: peer.did, iat: Math.floor(now.getTime() / 1000), nonce: randomUUID(), signerDid: options.identity.did, key });
  const response = await httpRequest(`${origin}${GOSSIP_HEADS_PATH}`, { method: "POST", headers: { authorization, "content-type": "application/json" },
    body: JSON.stringify(body), maxBytes: 4096, maxRedirects: 0, ca: options.ca, timeoutMs: options.timeoutMs });
  if (response.status !== 200 || (JSON.parse(response.body) as { accepted?: unknown })?.accepted !== true) {
    throw new PassportError(`peer did not acknowledge the publication (HTTP ${response.status})`);
  }
}

/**
 * Send one held equivocation proof to one configured peer.
 *
 * The proof is verified against this monitor's own trust before it is signed, so a monitor never
 * becomes the carrier of a claim it did not check. Receipt does not cause a further send by itself:
 * the receiver stores the proof and serves it in its own feed, which is where it travels onward.
 */
export async function publishGossipProof(options: Pick<GossipMonitorOptions, "dir" | "identity" | "peers" | "watch" | "ca" | "timeoutMs" | "now"> & {
  publishProof: boolean;
  peerDid: string;
  proof: EquivocationProof;
}): Promise<void> {
  if (options.publishProof !== true) throw new PassportError("publishing a proof needs explicit operator approval");
  const peer = options.peers.find((entry) => entry.did === options.peerDid);
  if (!peer || options.peers.filter((entry) => entry.did === options.peerDid).length !== 1 || peer.did === options.identity.did) {
    throw new PassportError("publication requires one specified configured peer");
  }
  const watches = new Map(options.watch.map((entry) => [entry.did, entry]));
  const cards = Object.fromEntries(options.watch.filter((entry) => typeof entry.registryCard === "string").map((entry) => [entry.did, entry.registryCard as string]));
  const report = await signGossipEquivocationReport({
    observer: options.identity,
    proof: options.proof,
    cards,
    trustedRegistries: new Set(watches.keys()),
    didCardFor: homeCardFetcher(watches, { timeoutMs: options.timeoutMs, ca: options.ca })(options.proof.did),
  });
  const origin = configuredOrigin(peer.url, true);
  const key = options.identity.keys.verification;
  const body = { proofs: [report] };
  const now = options.now?.() ?? new Date();
  const authorization = await signRequest({ method: "POST", path: GOSSIP_HEADS_PATH, query: "", body,
    registry: peer.did, iat: Math.floor(now.getTime() / 1000), nonce: randomUUID(), signerDid: options.identity.did, key });
  const response = await httpRequest(`${origin}${GOSSIP_HEADS_PATH}`, { method: "POST",
    headers: { authorization, "content-type": "application/json" }, body: JSON.stringify(body),
    maxBytes: 4096, maxRedirects: 0, ca: options.ca, timeoutMs: options.timeoutMs });
  if (response.status !== 200 || (JSON.parse(response.body) as { accepted?: unknown })?.accepted !== true) {
    throw new PassportError(`peer did not acknowledge the proof (HTTP ${response.status})`);
  }
}

export async function startGossipMonitor(options: GossipMonitorOptions): Promise<{
  url: string;
  store: GossipStore;
  sync: () => Promise<void>;
  close: () => Promise<void>;
}> {
  const now = options.now ?? (() => new Date());
  const host = options.host ?? "127.0.0.1";
  const interval = options.pollSeconds ?? 30;
  if (!Number.isSafeInteger(interval) || interval < 1 || interval > 86400) throw new PassportError("pollSeconds must be between 1 and 86400");
  if (!options.tls && !isLoopbackAddress(host)) throw new PassportError("a monitor listener without TLS must bind literal loopback");
  const did = options.identity.did;
  const key = options.identity.keys.verification;
  if (!isDidSeshat(did) || key.role !== "verification" || roleOfFragment(key.keyId) !== "verification") {
    throw new PassportError("a monitor needs its own DID verification key");
  }
  const peers = new Map<string, GossipEndpoint>();
  for (const peer of options.peers) {
    if (!isDidSeshat(peer.did) || peer.did === did || peers.has(peer.did) || roleOfFragment(peer.keyId) !== "verification") {
      throw new PassportError("peers must have distinct configured DIDs and verification keys");
    }
    publicJwkFromMultibase(peer.publicKeyMultibase);
    peers.set(peer.did, { ...peer, url: configuredOrigin(peer.url, true) });
  }
  const watches = new Map<string, GossipWatch>();
  for (const watch of options.watch) {
    if (!isDidSeshat(watch.did) || watches.has(watch.did) || (watch.registryCard !== undefined && typeof watch.registryCard !== "string")) {
      throw new PassportError("the watch list needs distinct registry DIDs and optional trusted cards");
    }
    watches.set(watch.did, { ...watch, url: configuredOrigin(watch.url, false) });
  }
  // One budget for the sweep, reset at its start and spent by every request it makes.
  const budget: FetchBudget = { remaining: options.maxFetchesPerSweep ?? MAX_FETCHES_PER_SWEEP };
  const cardFromHome = homeCardFetcher(watches, { timeoutMs: options.timeoutMs, ca: options.ca, budget });
  const store = new GossipStore({ dir: options.dir, peers, now, fetchBudget: budget,
    ...(options.shareProofs !== undefined ? { shareProofs: options.shareProofs } : {}),
    didCardFor: cardFromHome,
    // A proof's claims are fetched only from the origins this monitor was configured with, never
    // from an address the proof itself names.
    registryOrigins: new Map([...watches].map(([id, watch]) => [id, watch.url])),
    observer: { did, keyId: key.keyId, publicKeyMultibase: key.publicKeyMultibase },
    watch: new Map([...watches].map(([id, watch]) => [id, watch.registryCard ?? null])) });
  const notice = (source: string, kind: "error" | "conflict" | "proof", detail: string) => options.onNotice?.({ source, kind, detail });
  const cursorPath = join(options.dir, "gossip-peer-cursors.json");
  const cursors = (): Map<string, number> => {
    try {
      const saved = JSON.parse(readFileSync(cursorPath, "utf8")) as [string, number][];
      if (!Array.isArray(saved) || saved.some((value) => !Array.isArray(value) || !isDidSeshat(value[0]) ||
          !Number.isSafeInteger(value[1]) || value[1] < 0)) throw new PassportError("invalid local peer cursor store");
      return new Map(saved);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      return new Map();
    }
  };
  const saveCursor = (peer: string, cursor: number): void => withRegistryDirectoryLock(options.dir, () => {
    const state = cursors();
    state.set(peer, Math.max(cursor, state.get(peer) ?? 0));
    const tmp = `${cursorPath}.${randomUUID()}.tmp`;
    try { writeFileSync(tmp, JSON.stringify([...state]), { flag: "wx", mode: 0o600 }); renameSync(tmp, cursorPath); }
    finally { rmSync(tmp, { force: true }); }
  });
  const transport = { maxRedirects: 0, timeoutMs: options.timeoutMs ?? 5000, ca: options.ca };
  let stopping = false;
  let running: Promise<void> | null = null;
  async function sweep(): Promise<void> {
    budget.remaining = options.maxFetchesPerSweep ?? MAX_FETCHES_PER_SWEEP;
    for (const [registry, watch] of watches) {
      if (stopping) return;
      try {
        if (!spendFetch(budget)) { notice(registry, "error", "the outbound fetch budget for this sweep is spent; this registry waits for the next sweep"); continue; }
        const response = await httpRequest(`${watch.url}/log/head`, { ...transport, maxBytes: 16_384 });
        if (response.status !== 200) throw new PassportError(`registry head request returned ${response.status}`);
        const value = JSON.parse(response.body) as { head?: unknown };
        if (typeof value.head !== "string") throw new PassportError("registry response carries no signed head");
        const report = await signGossipHeadReport({ observer: options.identity, head: value.head, observedAt: now(), registryCard: watch.registryCard });
        if (report.registry !== registry) throw new PassportError("registry endpoint returned a head for a different DID");
        if ((await store.acceptLocal(report)).outcome === "conflict") notice(registry, "conflict", `split view for ${registry} at tree size ${report.tree_size} retained locally`);
      } catch (error) { notice(registry, "error", error instanceof Error ? error.message : "could not observe registry"); }
    }
    for (const peer of peers.values()) {
      if (stopping) return;
      try {
        let cursor = cursors().get(peer.did) ?? 0;
        for (let pages = 0; pages < MAX_PAGES_PER_PEER && !stopping; pages += 1) {
          // Out of budget: stop with this peer and let the ones after it be read, rather than
          // spending the rest of the sweep on one feed.
          if (!spendFetch(budget)) { notice(peer.did, "error", "the outbound fetch budget for this sweep is spent; the rest of this peer's feed waits for the next sweep"); break; }
          const query = `since=${cursor}`;
          const authorization = await signRequest({ method: "GET", path: GOSSIP_HEADS_PATH, query, body: null,
            registry: peer.did, iat: Math.floor(now().getTime() / 1000), nonce: randomUUID(), signerDid: did, key });
          const answer = await httpRequest(`${peer.url}${GOSSIP_HEADS_PATH}?${query}`, {
            ...transport, maxBytes: PULLER_PAGE_MAX_BYTES, headers: { authorization },
          });
          if (answer.status !== 200) throw new PassportError(`peer returned ${answer.status}`);
          const page = JSON.parse(answer.body) as { reports?: unknown; cursor?: unknown; more?: unknown; proofs?: unknown };
          if (!Array.isArray(page.reports) || page.reports.length > PAGE_LIMIT || typeof page.more !== "boolean" ||
              typeof page.cursor !== "number" || !Number.isSafeInteger(page.cursor) || page.cursor < cursor ||
              ((page.more || page.reports.length > 0) && page.cursor === cursor)) throw new PassportError("invalid gossip page or cursor");
          for (const report of page.reports) {
            // The peer may watch more registries than we do. Do not accept them or block the
            // rest of the page on them. Malformed reports for our own watch list fail the pull.
            if (report !== null && typeof report === "object" && typeof report.registry === "string" && !watches.has(report.registry)) continue;
            if ((await store.acceptPeer(peer.did, report)).outcome === "conflict") notice(peer.did, "conflict", `split view for ${report.registry} at tree size ${report.tree_size} retained locally`);
          }
          // Proofs are served whole by a peer that shares them, and each one is checked here against
          // this monitor's own anchors and cards before it is stored or served onward.
          if (Array.isArray(page.proofs)) {
            for (const proof of page.proofs.slice(0, 64)) {
              try {
                const accepted = await store.acceptProof(peer.did, proof);
                if (accepted.outcome === "accepted") {
                  const subject = (proof as { subject?: unknown }).subject;
                  notice(peer.did, "proof", `verified an equivocation proof about ${typeof subject === "string" ? subject : "an unnamed DID"}`);
                }
              } catch (error) {
                notice(peer.did, "error", error instanceof Error ? error.message : "a peer sent a proof that does not verify");
              }
            }
          }
          if (page.cursor !== cursor) saveCursor(peer.did, page.cursor);
          cursor = page.cursor;
          if (!page.more) break;
        }
      } catch (error) { notice(peer.did, "error", error instanceof Error ? error.message : "could not pull peer observations"); }
    }
  }
  const sync = (): Promise<void> => running ??= sweep().finally(() => { running = null; });
  const handler = (request: IncomingMessage, response: ServerResponse): void => {
    void (async () => {
      try {
        const url = new URL(request.url ?? "/", "http://monitor.invalid");
        if ((request.method !== "GET" && request.method !== "POST") || url.pathname !== GOSSIP_HEADS_PATH) return reply(response, 404, { error: "route not found" });
        const tls = (request.socket as { encrypted?: boolean }).encrypted === true;
        if (!tls && ![request.socket.remoteAddress, request.socket.localAddress].every((address) => address !== undefined && isLoopbackAddress(address))) {
          return reply(response, 403, { error: "gossip requires TLS except on a loopback connection" });
        }
        const publication = request.method === "POST";
        const since = url.searchParams.get("since") ?? "0";
        if ((publication && url.search !== "") || [...url.searchParams.keys()].some((key) => key !== "since") ||
            url.searchParams.getAll("since").length > 1 || !/^\d{1,16}$/.test(since)) return reply(response, 400, { error: "invalid gossip query" });
        if (request.headers.authorization === undefined) return reply(response, 401, { error: "a configured peer must sign the request" });
        const body = publication ? await publicationBody(request) : null;
        const verdict = await verifyRequestSignature({ authorization: request.headers.authorization, method: request.method,
          path: GOSSIP_HEADS_PATH, query: url.search.slice(1), body, registry: did, now: now(),
          resolveKey: (caller, _at, kid) => peers.get(caller)?.keyId === kid ? peers.get(caller)!.publicKeyMultibase : null,
          consumeNonce: (nonce, deadline, time) => withRegistryDirectoryLock(options.dir,
            () => consumePersistedNonce(options.dir, nonce, deadline, time)),
        });
        if (!verdict.ok || verdict.did === null) return reply(response, 401, { error: "a configured peer must sign the request" });
        if (publication && body?.proofs !== undefined) {
          const imported = await store.acceptPublishedProofs(verdict.did, body.proofs);
          if (imported.stored) notice(verdict.did, "proof", `published equivocation proof about ${imported.subject} retained locally`);
          return reply(response, 200, { accepted: true });
        }
        if (publication) {
          const imported = await store.acceptPublishedConflict(verdict.did, body?.reports);
          if (imported.stored) notice(verdict.did, "conflict",
            `published split view for ${imported.evidence.registry} at tree size ${imported.evidence.tree_size} retained locally`);
          return reply(response, 200, { accepted: true });
        }
        return reply(response, 200, store.feed(Number(since)));
      } catch { return reply(response, 409, { error: "the local gossip feed or requested cursor is unavailable" }); }
    })();
  };
  const server = options.tls ? createTlsServer(options.tls, handler) : createServer(handler);
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 8082, host, () => { server.off("error", reject); resolve(); });
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new PassportError("monitor did not bind a TCP port");
  const timer = setInterval(() => { void sync(); }, interval * 1000).unref();
  return { url: `${options.tls ? "https" : "http"}://${host.includes(":") ? `[${host}]` : host}:${address.port}`, store, sync,
    close: async () => {
      stopping = true;
      clearInterval(timer);
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeIdleConnections?.();
      await Promise.all([closed, running]);
    },
  };
}
