// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { join } from "node:path";
import { isDidPangea, publicJwkFromMultibase, roleOfFragment } from "./didpangea.js";
import { GossipStore } from "./gossip-store.js";
import { signGossipHeadReport, type GossipPeerKey } from "./gossip.js";
import { httpRequest, isLoopbackAddress } from "./http.js";
import { PassportError } from "./issue.js";
import { consumePersistedNonce, signRequest, verifyRequestSignature } from "./registry-auth.js";
import { withRegistryDirectoryLock } from "./registry.js";
import type { AgentIdentity } from "./types.js";

export const GOSSIP_HEADS_PATH = "/gossip/heads";
const PAGE_LIMIT = 50;
const MAX_PAGES_PER_PEER = 5;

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
  onNotice?: (notice: { source: string; kind: "error" | "conflict"; detail: string }) => void;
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

function reply(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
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
  if (!isDidPangea(did) || key.role !== "verification" || roleOfFragment(key.keyId) !== "verification") {
    throw new PassportError("a monitor needs its own DID verification key");
  }
  const peers = new Map<string, GossipEndpoint>();
  for (const peer of options.peers) {
    if (!isDidPangea(peer.did) || peer.did === did || peers.has(peer.did) || roleOfFragment(peer.keyId) !== "verification") {
      throw new PassportError("peers must have distinct configured DIDs and verification keys");
    }
    publicJwkFromMultibase(peer.publicKeyMultibase);
    peers.set(peer.did, { ...peer, url: configuredOrigin(peer.url, true) });
  }
  const watches = new Map<string, GossipWatch>();
  for (const watch of options.watch) {
    if (!isDidPangea(watch.did) || watches.has(watch.did) || (watch.registryCard !== undefined && typeof watch.registryCard !== "string")) {
      throw new PassportError("the watch list needs distinct registry DIDs and optional trusted cards");
    }
    watches.set(watch.did, { ...watch, url: configuredOrigin(watch.url, false) });
  }
  const store = new GossipStore({ dir: options.dir, peers, now,
    observer: { did, keyId: key.keyId, publicKeyMultibase: key.publicKeyMultibase },
    watch: new Map([...watches].map(([id, watch]) => [id, watch.registryCard ?? null])) });
  const notice = (source: string, kind: "error" | "conflict", detail: string) => options.onNotice?.({ source, kind, detail });
  const cursorPath = join(options.dir, "gossip-peer-cursors.json");
  const cursors = (): Map<string, number> => {
    try {
      const saved = JSON.parse(readFileSync(cursorPath, "utf8")) as [string, number][];
      if (!Array.isArray(saved) || saved.some((value) => !Array.isArray(value) || !isDidPangea(value[0]) ||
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
    for (const [registry, watch] of watches) {
      if (stopping) return;
      try {
        const response = await httpRequest(`${watch.url}/log/head`, { ...transport, maxBytes: 16_384 });
        if (response.status !== 200) throw new PassportError(`registry head request returned ${response.status}`);
        const value = JSON.parse(response.body) as { head?: unknown };
        if (typeof value.head !== "string") throw new PassportError("registry response carries no signed head");
        const report = await signGossipHeadReport({ observer: options.identity, head: value.head, observedAt: now(), registryCard: watch.registryCard });
        if (report.registry !== registry) throw new PassportError("registry endpoint returned a head for a different DID");
        if ((await store.acceptLocal(report)).outcome === "conflict") notice(registry, "conflict", "independently anchored conflicting heads retained locally");
      } catch (error) { notice(registry, "error", error instanceof Error ? error.message : "could not observe registry"); }
    }
    for (const peer of peers.values()) {
      if (stopping) return;
      try {
        let cursor = cursors().get(peer.did) ?? 0;
        for (let pages = 0; pages < MAX_PAGES_PER_PEER && !stopping; pages += 1) {
          const query = `since=${cursor}`;
          const authorization = await signRequest({ method: "GET", path: GOSSIP_HEADS_PATH, query, body: null,
            registry: peer.did, iat: Math.floor(now().getTime() / 1000), nonce: randomUUID(), signerDid: did, key });
          const answer = await httpRequest(`${peer.url}${GOSSIP_HEADS_PATH}?${query}`, {
            ...transport, maxBytes: 1_500_000, headers: { authorization },
          });
          if (answer.status !== 200) throw new PassportError(`peer returned ${answer.status}`);
          const page = JSON.parse(answer.body) as { reports?: unknown; cursor?: unknown; more?: unknown };
          if (!Array.isArray(page.reports) || page.reports.length > PAGE_LIMIT || typeof page.more !== "boolean" ||
              typeof page.cursor !== "number" || !Number.isSafeInteger(page.cursor) || page.cursor < cursor ||
              ((page.more || page.reports.length > 0) && page.cursor === cursor)) throw new PassportError("invalid gossip page or cursor");
          for (const report of page.reports) {
            // The peer may watch more registries than we do. Do not accept them or block the
            // rest of the page on them. Malformed reports for our own watch list fail the pull.
            if (report !== null && typeof report === "object" && typeof report.registry === "string" && !watches.has(report.registry)) continue;
            if ((await store.acceptPeer(peer.did, report)).outcome === "conflict") notice(peer.did, "conflict", "independently anchored conflicting heads retained locally");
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
        if (request.method !== "GET" || url.pathname !== GOSSIP_HEADS_PATH) return reply(response, 404, { error: "route not found" });
        const tls = (request.socket as { encrypted?: boolean }).encrypted === true;
        if (!tls && ![request.socket.remoteAddress, request.socket.localAddress].every((address) => address !== undefined && isLoopbackAddress(address))) {
          return reply(response, 403, { error: "gossip requires TLS except on a loopback connection" });
        }
        const since = url.searchParams.get("since") ?? "0";
        if ([...url.searchParams.keys()].some((key) => key !== "since") || url.searchParams.getAll("since").length > 1 ||
            !/^\d{1,16}$/.test(since)) return reply(response, 400, { error: "invalid gossip cursor" });
        const verdict = await verifyRequestSignature({ authorization: request.headers.authorization, method: "GET",
          path: GOSSIP_HEADS_PATH, query: url.search.slice(1), body: null, registry: did, now: now(),
          resolveKey: (caller, _at, kid) => peers.get(caller)?.keyId === kid ? peers.get(caller)!.publicKeyMultibase : null,
          consumeNonce: (nonce, deadline, time) => withRegistryDirectoryLock(options.dir,
            () => consumePersistedNonce(options.dir, nonce, deadline, time)),
        });
        if (!verdict.ok) return reply(response, 401, { error: "a configured peer must sign the request" });
        return reply(response, 200, store.feed(Number(since)));
      } catch { return reply(response, 409, { error: "the local gossip feed or requested cursor is unavailable" }); }
    })();
  };
  const server = options.tls ? createTlsServer(options.tls, handler) : createServer(handler);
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
