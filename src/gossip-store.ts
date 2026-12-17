// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { createHash, randomUUID } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyGossipHeadReport, type GossipHeadReport, type GossipPeerKey } from "./gossip.js";
import { PassportError } from "./issue.js";
import { withRegistryDirectoryLock } from "./registry.js";

const STORE_FILE = "gossip-heads.json";
const MAX_PAGE = 50;

interface SavedReport {
  report: Readonly<GossipHeadReport>;
  anchorDigest: string | null;
  source: "local" | "peer";
  cursor: number;
  receivedAt: string;
}

export interface GossipSplitView {
  registry: string;
  tree_size: number;
  detected_at: string;
  anchor_digest: string;
  reports: Readonly<GossipHeadReport>[];
}

interface SavedState {
  cursor: number;
  observations: SavedReport[];
  conflicts: GossipSplitView[];
  /** Stop publishing heads if a conflicting view could not be saved without deleting evidence. */
  evidenceQuotaReached: boolean;
}

export interface GossipHeadPage {
  reports: Readonly<GossipHeadReport>[];
  cursor: number;
  more: boolean;
}

export type GossipIngest = { outcome: "accepted" | "duplicate" | "conflict" };

function boundedPositive(value: number, max: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new PassportError(`${name} must be between 1 and ${max}`);
  return value;
}

function sameSlot(left: { registry: string; tree_size: number }, right: { registry: string; tree_size: number }): boolean {
  return left.registry === right.registry && left.tree_size === right.tree_size;
}

/** A monitor's own on-disk observations and evidence. This class does no network work. */
export class GossipStore {
  private readonly dir: string;
  private readonly observer: GossipPeerKey;
  private readonly peers: ReadonlyMap<string, GossipPeerKey>;
  private readonly watch: ReadonlyMap<string, string | null>;
  private readonly perRegistry: number;
  private readonly evidenceHeads: number;
  private readonly clock: () => Date;

  constructor(options: {
    dir: string;
    observer: GossipPeerKey;
    peers: ReadonlyMap<string, GossipPeerKey>;
    watch: ReadonlyMap<string, string | null>;
    maxReportsPerRegistry?: number;
    maxEvidenceHeads?: number;
    now?: () => Date;
  }) {
    this.dir = options.dir;
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    if (options.watch.size > 64 || options.peers.size > 64) throw new PassportError("a monitor supports at most 64 configured peers and 64 watched registries");
    this.observer = { ...options.observer };
    this.peers = new Map([...options.peers].map(([id, peer]) => [id, { ...peer }]));
    this.watch = new Map(options.watch);
    this.perRegistry = boundedPositive(options.maxReportsPerRegistry ?? 32, 128, "reports per registry");
    this.evidenceHeads = boundedPositive(options.maxEvidenceHeads ?? 128, 512, "evidence heads");
    if (this.evidenceHeads < 2) throw new PassportError("the evidence quota must hold at least two heads");
    this.clock = options.now ?? (() => new Date());
  }

  async acceptLocal(report: unknown): Promise<GossipIngest> {
    return await this.accept(report, this.observer, "local");
  }

  async acceptPeer(peerDid: string, report: unknown): Promise<GossipIngest> {
    const peer = this.peers.get(peerDid);
    if (!peer || peerDid === this.observer.did || peerDid !== peer.did) throw new PassportError("the report did not come from a configured peer");
    return await this.accept(report, peer, "peer");
  }

  /** Import a deliberate publication. Validate the entire pair before changing disk state. */
  async acceptPublishedConflict(peerDid: string, raw: unknown): Promise<{ evidence: GossipSplitView; stored: boolean }> {
    const peer = this.peers.get(peerDid);
    if (!peer || peerDid !== peer.did || !Array.isArray(raw) || raw.length !== 2) {
      throw new PassportError("a publication needs one submitted pair from a configured peer");
    }
    const now = this.clock();
    const verdicts = await Promise.all(raw.map((item) => verifyGossipHeadReport(item, { peer, watch: this.watch, now })));
    const [left, right] = verdicts;
    if (!left?.valid || !right?.valid || !left.anchoredByReceiver || !right.anchoredByReceiver ||
        !sameSlot(left.report, right.report) || left.report.root === right.report.root) {
      throw new PassportError("the published pair is not an independently anchored split view");
    }
    const { registry, tree_size } = left.report;
    const card = this.watch.get(registry);
    if (typeof card !== "string") throw new PassportError("the published pair needs a receiver anchor");
    const anchor_digest = createHash("sha256").update(card).digest("hex");
    return withRegistryDirectoryLock(this.dir, () => {
      const state = this.read();
      const existing = state.conflicts.find((conflict) => sameSlot(conflict, left.report));
      if (existing && existing.anchor_digest !== anchor_digest) throw new PassportError("the saved split view used a different anchor");
      const previous = existing?.reports ?? [];
      const observed = state.observations.filter((entry) => entry.anchorDigest === anchor_digest && sameSlot(entry.report, left.report));
      const reports = new Map<string, Readonly<GossipHeadReport>>();
      for (const report of [...previous, ...observed.map((entry) => entry.report), left.report, right.report]) {
        if (!reports.has(report.root)) reports.set(report.root, report);
      }
      if (existing && reports.size === previous.length) return { evidence: existing, stored: false };
      this.reserveEvidence(state, reports.size - previous.length);
      const conflict = { registry, tree_size, anchor_digest, detected_at: existing?.detected_at ?? now.toISOString(),
        reports: [...reports.values()] };
      state.conflicts = [...state.conflicts.filter((entry) => entry !== existing), conflict];
      state.observations = state.observations.filter((entry) => !sameSlot(entry.report, conflict));
      this.write(state);
      return { evidence: conflict, stored: true };
    });
  }

  /** Feed only local observations. Neither peer reports nor any known conflict are relayed. */
  feed(since: number, limit = MAX_PAGE): GossipHeadPage {
    if (!Number.isSafeInteger(since) || since < 0) throw new PassportError("the gossip cursor must be a non-negative integer");
    boundedPositive(limit, MAX_PAGE, "gossip page size");
    const state = this.read();
    if (since > state.cursor) throw new PassportError("the gossip cursor is ahead of this monitor's store");
    if (state.evidenceQuotaReached) throw new PassportError("gossip feed held: split-view evidence quota reached");
    const local = state.observations.filter((entry) => entry.source === "local" && entry.cursor > since &&
      this.watch.has(entry.report.registry));
    const page = local.slice(0, limit);
    const more = local.length > page.length;
    return { reports: page.map((entry) => entry.report), cursor: more ? page[page.length - 1]!.cursor : state.cursor, more };
  }

  conflicts(): GossipSplitView[] {
    return this.read().conflicts;
  }

  private async accept(raw: unknown, peer: GossipPeerKey, source: SavedReport["source"]): Promise<GossipIngest> {
    const now = this.clock();
    const verified = await verifyGossipHeadReport(raw, { peer, watch: this.watch, now });
    if (!verified.valid) throw new PassportError(verified.errors.join("; "));
    const { report, anchoredByReceiver } = verified;
    const anchor = this.watch.get(report.registry);
    const anchorDigest = anchoredByReceiver && typeof anchor === "string" ? createHash("sha256").update(anchor).digest("hex") : null;
    return withRegistryDirectoryLock(this.dir, () => {
      const state = this.read();
      const existingConflict = state.conflicts.find((entry) => sameSlot(entry, report));
      if (existingConflict) {
        if (anchorDigest !== existingConflict.anchor_digest || existingConflict.reports.some((entry) => entry.root === report.root)) return { outcome: "duplicate" };
        this.reserveEvidence(state, 1);
        existingConflict.reports.push(report);
        this.write(state);
        return { outcome: "conflict" };
      }

      const conflicting = anchorDigest !== null ? state.observations.find((entry) => entry.anchorDigest === anchorDigest &&
        sameSlot(entry.report, report) && entry.report.root !== report.root) : undefined;
      if (conflicting && anchorDigest !== null) {
        this.reserveEvidence(state, 2);
        state.conflicts.push({ registry: report.registry, tree_size: report.tree_size, detected_at: now.toISOString(), anchor_digest: anchorDigest,
          reports: [conflicting.report, report] });
        state.observations = state.observations.filter((entry) => !sameSlot(entry.report, report));
        this.write(state);
        return { outcome: "conflict" };
      }

      const duplicate = state.observations.find((entry) => sameSlot(entry.report, report) && entry.report.root === report.root);
      if (duplicate && !(source === "local" && duplicate.source === "peer") && !(anchorDigest !== null && duplicate.anchorDigest !== anchorDigest)) {
        return { outcome: "duplicate" };
      }
      if (duplicate) state.observations = state.observations.filter((entry) => entry !== duplicate);
      state.cursor = boundedPositive(state.cursor + 1, Number.MAX_SAFE_INTEGER, "gossip cursor");
      state.observations.push({ report, anchorDigest, source, cursor: state.cursor, receivedAt: now.toISOString() });
      const forRegistry = state.observations.filter((entry) => entry.report.registry === report.registry);
      const remove = new Set(forRegistry.slice(0, Math.max(0, forRegistry.length - this.perRegistry)));
      state.observations = state.observations.filter((entry) => !remove.has(entry));
      this.write(state);
      return { outcome: "accepted" };
    });
  }

  private reserveEvidence(state: SavedState, heads: number): void {
    if (state.evidenceQuotaReached || state.conflicts.reduce((n, entry) => n + entry.reports.length, 0) + heads > this.evidenceHeads) {
      state.evidenceQuotaReached = true;
      this.write(state);
      throw new PassportError("split-view evidence quota reached; existing evidence was kept and the feed was held");
    }
  }

  private read(): SavedState {
    try {
      const state = JSON.parse(readFileSync(join(this.dir, STORE_FILE), "utf8")) as SavedState;
      if (!Number.isSafeInteger(state.cursor) || state.cursor < 0 || !Array.isArray(state.observations) ||
          !Array.isArray(state.conflicts) || typeof state.evidenceQuotaReached !== "boolean") throw new PassportError("invalid local gossip store");
      return state;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      return { cursor: 0, observations: [], conflicts: [], evidenceQuotaReached: false };
    }
  }

  private write(state: SavedState): void {
    const path = join(this.dir, STORE_FILE);
    const tmp = `${path}.${randomUUID()}.tmp`;
    try {
      const fd = openSync(tmp, "wx", 0o600);
      try { writeFileSync(fd, JSON.stringify(state)); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, path);
      const parent = openSync(this.dir, "r");
      try { fsyncSync(parent); } finally { closeSync(parent); }
    } finally {
      rmSync(tmp, { force: true });
    }
  }
}
