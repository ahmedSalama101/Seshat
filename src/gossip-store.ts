// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { createHash, randomUUID } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyGossipEquivocationReport, verifyGossipHeadReport, type GossipEquivocationReport, type GossipHeadReport, type GossipPeerKey } from "./gossip.js";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";
import type { FetchBudget } from "./log.js";
import { withRegistryDirectoryLock } from "./registry.js";

const STORE_FILE = "gossip-heads.json";
const MAX_PAGE = 50;

/**
 * The largest page a feed may serialise to, in bytes.
 *
 * A count limit is not a size limit: 50 heads, each with an 8 KiB head and a 16 KiB signature,
 * already exceed a megabyte, and proofs were served on top of that with no budget at all. A peer
 * could then hand out a page larger than any puller accepts, the pull failed, and that peer's feed
 * stopped for every sweep afterwards - a stall that looks like an idle peer from both ends.
 */
export const MAX_FEED_BYTES = 512 * 1024;

/**
 * The share of a page that proofs may take, and the most a store will hold.
 *
 * A fixed share of the same constant the puller's cap is built from, so "a page always fits"
 * follows from arithmetic rather than from an estimate of how big a proof is. A store that holds no
 * more than this serves everything it holds in one page, which is why proofs need no cursor.
 */
export const MAX_FEED_PROOF_BYTES = Math.floor(MAX_FEED_BYTES / 4);

/**
 * The smallest page a store may be configured for.
 *
 * Above the largest a single report can be - an 8 KiB head and a 16 KiB signature, plus the
 * envelope - so one report always fits and a page can never be too small to make progress. Without
 * that floor a tiny budget would leave the cursor stuck on the same report for ever.
 */
export const MIN_FEED_BYTES = 64 * 1024;

/**
 * The most a puller will read from a peer in one page: the server's maximum page plus room for the
 * envelope and headers. Imported by the monitor so the two numbers cannot drift apart.
 */
export const PULLER_PAGE_MAX_BYTES = MAX_FEED_BYTES + 64 * 1024;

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

interface SavedProof {
  report: Readonly<GossipEquivocationReport>;
  receivedAt: string;
  /** SHA3-256 of the canonical proof: the same proof arriving twice is stored once. */
  digest: string;
}

interface SavedState {
  cursor: number;
  observations: SavedReport[];
  conflicts: GossipSplitView[];
  /** Verified equivocation proofs, served to peers unless the operator turned sharing off. */
  proofs: SavedProof[];
  /** Stop publishing heads if a conflicting view could not be saved without deleting evidence. */
  evidenceQuotaReached: boolean;
}

export interface GossipHeadPage {
  reports: Readonly<GossipHeadReport>[];
  cursor: number;
  more: boolean;
  /**
   * Verified equivocation proofs, served whole so a receiver can re-check them. Empty when the
   * operator turned sharing off. A proof is relayed where a head report is not, because a receiver
   * verifies the proof itself and never adopts the carrier's trust.
   */
  proofs: Readonly<GossipEquivocationReport>[];
}

export type GossipIngest = { outcome: "accepted" | "duplicate" | "conflict" };

function boundedPositive(value: number, max: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new PassportError(`${name} must be between 1 and ${max}`);
  return value;
}

/** The subject a report names, read defensively: verification refuses it if it is not a DID. */
function snapshotSubject(report: unknown): string {
  const subject = (report as { subject?: unknown } | null)?.subject;
  return typeof subject === "string" ? subject : "";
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
  private readonly maxProofs: number;
  private readonly maxFeedBytes: number;
  private readonly maxProofBytes: number;
  private readonly shareProofs: boolean;
  private readonly registryOrigins?: ReadonlyMap<string, string>;
  private readonly fetchBudget?: FetchBudget;
  private readonly didCardFor?: (subjectDid: string) => (homeRegistryDid: string) => Promise<string | null>;
  private readonly clock: () => Date;

  constructor(options: {
    dir: string;
    observer: GossipPeerKey;
    peers: ReadonlyMap<string, GossipPeerKey>;
    watch: ReadonlyMap<string, string | null>;
    maxReportsPerRegistry?: number;
    maxEvidenceHeads?: number;
    maxProofs?: number;
    /** The most one page may serialise to. Cannot exceed `MAX_FEED_BYTES`, the page a puller accepts. */
    maxFeedBytes?: number;
    /** The most held proofs may take. Cannot exceed the page's proof share. */
    maxProofBytes?: number;
    /** Serve held proofs to configured peers. On by default; an operator can turn it off. */
    shareProofs?: boolean;
    /**
     * How this monitor fetches a DID's card from a registry, for proof authorisation.
     *
     * A factory, because the callback the proof verifier calls names only the home registry: the
     * subject is fixed per proof, and binding it here keeps one proof's lookup from answering for
     * another's.
     */
    didCardFor?: (subjectDid: string) => (homeRegistryDid: string) => Promise<string | null>;
    /**
     * The URL configured for each watched registry, by DID.
     *
     * A proof names the URL its claims live at and that URL is fetched. Constraining the fetch to
     * the origin configured here is what stops a peer's proof from making this monitor request an
     * address of the peer's choosing.
     */
    registryOrigins?: ReadonlyMap<string, string>;
    /** The sweep's outbound fetch budget, shared with everything else that reaches out. */
    fetchBudget?: FetchBudget;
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
    this.maxProofs = boundedPositive(options.maxProofs ?? 32, 256, "held proofs");
    // Both are bounded by the constants the puller's cap is built from: a store that could be
    // configured past them could hand out a page no puller accepts, which is the stall itself.
    this.maxFeedBytes = boundedPositive(options.maxFeedBytes ?? MAX_FEED_BYTES, MAX_FEED_BYTES, "feed page bytes");
    if (this.maxFeedBytes < MIN_FEED_BYTES) throw new PassportError(`a feed page must be at least ${MIN_FEED_BYTES} bytes, so one report always fits`);
    this.maxProofBytes = boundedPositive(options.maxProofBytes ?? MAX_FEED_PROOF_BYTES, MAX_FEED_PROOF_BYTES, "held-proof bytes");
    this.shareProofs = options.shareProofs !== false;
    if (options.didCardFor !== undefined) this.didCardFor = options.didCardFor;
    if (options.registryOrigins !== undefined) this.registryOrigins = new Map(options.registryOrigins);
    if (options.fetchBudget !== undefined) this.fetchBudget = options.fetchBudget;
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
    // Proofs first, within their fixed share: a report burst must not crowd them out, and a proof
    // page is served whole or not at all.
    const proofs: Readonly<GossipEquivocationReport>[] = [];
    let proofBytes = 0;
    if (this.shareProofs) {
      for (const entry of state.proofs) {
        const size = Buffer.byteLength(JSON.stringify(entry.report), "utf8") + 1;
        if (proofBytes + size > this.maxProofBytes) break;
        proofs.push(entry.report);
        proofBytes += size;
      }
    }
    const envelope = Buffer.byteLength(JSON.stringify({ reports: [], cursor: since, more: true, proofs }), "utf8");
    const reportsBudget = this.maxFeedBytes - envelope;
    const candidates = local.slice(0, limit);
    const reports: Readonly<GossipHeadReport>[] = [];
    let reportBytes = 0;
    for (const entry of candidates) {
      const size = Buffer.byteLength(JSON.stringify(entry.report), "utf8") + 1;
      if (reportBytes + size > reportsBudget) break;
      reports.push(entry.report);
      reportBytes += size;
    }
    const more = local.length > reports.length;
    return {
      reports,
      cursor: more ? candidates[reports.length - 1]!.cursor : state.cursor,
      more,
      proofs,
    };
  }

  /**
   * Accept an equivocation report from a configured peer.
   *
   * The report is checked against this receiver's own anchors and cards, never against the
   * sender's word, and a proof that does not check out is refused rather than stored as a finding.
   */
  async acceptProof(peerDid: string, report: unknown): Promise<{ outcome: "accepted" | "duplicate" }> {
    const peer = this.peers.get(peerDid);
    if (!peer || peerDid !== peer.did || peerDid === this.observer.did) throw new PassportError("the report did not come from a configured peer");
    const verified = await verifyGossipEquivocationReport(report, {
      peer,
      cards: Object.fromEntries([...this.watch].filter(([, card]) => typeof card === "string") as [string, string][]),
      trustedRegistries: new Set(this.watch.keys()),
      ...(this.didCardFor !== undefined ? { didCardFor: this.didCardFor(snapshotSubject(report)) } : {}),
      ...(this.registryOrigins !== undefined ? { registryOrigins: this.registryOrigins } : {}),
      ...(this.fetchBudget !== undefined ? { budget: this.fetchBudget } : {}),
      now: this.clock(),
    });
    if (!verified.valid || verified.report === null) throw new PassportError(verified.errors.join("; "));
    const snapshot = verified.report;
    const digest = createHash("sha3-256").update(canonicalize(snapshot.proof)).digest("hex");
    return withRegistryDirectoryLock(this.dir, () => {
      const state = this.read();
      if (state.proofs.some((entry) => entry.digest === digest)) return { outcome: "duplicate" };
      if (state.proofs.length >= this.maxProofs) throw new PassportError("the held-proof quota is full; existing proofs were kept");
      // Bytes as well as count: many small proofs fit the count and would still overflow a page,
      // which is the stall this quota exists to prevent.
      const held = state.proofs.reduce((sum, entry) => sum + Buffer.byteLength(JSON.stringify(entry.report), "utf8") + 1, 0);
      if (held + Buffer.byteLength(JSON.stringify(snapshot), "utf8") + 1 > this.maxProofBytes) {
        throw new PassportError("the held-proof quota is full; existing proofs were kept");
      }
      state.proofs.push({ report: snapshot, receivedAt: this.clock().toISOString(), digest });
      this.write(state);
      return { outcome: "accepted" };
    });
  }

  /** A deliberate publication of one proof, validated in full before anything is written. */
  async acceptPublishedProofs(peerDid: string, raw: unknown): Promise<{ stored: boolean; subject: string }> {
    if (!Array.isArray(raw) || raw.length !== 1) throw new PassportError("a publication needs one submitted proof");
    const outcome = await this.acceptProof(peerDid, raw[0]);
    const verified = await verifyGossipEquivocationReport(raw[0], {
      peer: this.peers.get(peerDid) as GossipPeerKey,
      trustedRegistries: new Set(this.watch.keys()),
      ...(this.didCardFor !== undefined ? { didCardFor: this.didCardFor(snapshotSubject(raw[0])) } : {}),
      ...(this.registryOrigins !== undefined ? { registryOrigins: this.registryOrigins } : {}),
      ...(this.fetchBudget !== undefined ? { budget: this.fetchBudget } : {}),
      now: this.clock(),
    });
    return { stored: outcome.outcome === "accepted", subject: verified.report?.subject ?? "" };
  }

  /** Whether held proofs are served to configured peers. */
  sharingProofs(): boolean {
    return this.shareProofs;
  }

  proofs(): Readonly<GossipEquivocationReport>[] {
    return this.read().proofs.map((entry) => entry.report);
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
      // A store written before proofs existed has none, and reads as empty rather than invalid.
      return { ...state, proofs: Array.isArray(state.proofs) ? state.proofs : [] };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      return { cursor: 0, observations: [], conflicts: [], proofs: [], evidenceQuotaReached: false };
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
