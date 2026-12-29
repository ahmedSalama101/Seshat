// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Anchoring the action log's head on a schedule, rather than on every append (R-088, SPEC §12.66).
 *
 * An anchor write is a transaction, and a transaction per action prices acting: an agent that delegates a
 * hundred times a day pays a hundred times, and each payment buys the same thing - a value the log's owner
 * cannot change afterwards. What the log needs is that value to be recent, not that it is fresh after every
 * entry. So the default is a timer: the current head is anchored every so often, and one anchor covers every
 * entry under it.
 *
 * **What the timer does not do.** It does not make the operator publish, and it does not decide what "recent"
 * is for a verifier - `verifyActionLog` compares a log against whatever anchor it is given, and a verifier
 * that wants an anchor no older than an hour says so itself. The interval here is the operator's promise, and
 * it is configuration rather than a constant for that reason.
 *
 * **The per-append path is still here.** `appendAnchoredAction` in `action-log.ts` writes an anchor for every
 * append, and it stays available because a caller with a reason for it - a low-volume log, or one whose entries
 * are individually valuable - should not have to reimplement it. It is not the default, and this module is.
 *
 * **A fire with nothing new writes nothing.** The anchor names a head and a length, so anchoring an unchanged
 * head again would publish the same commitment twice and pay for both. The scheduler remembers what it last
 * anchored and skips a fire when the head has not moved; a caller that wants a heartbeat re-anchor asks for one
 * explicitly with `anchorHead`.
 */

import { anchorActionLogHead, type Anchor, type AnchorReceipt } from "./anchor.js";
import type { ActionEntry } from "./action-log.js";

/** How often the head is anchored when the caller says nothing: once a minute. */
export const DEFAULT_ANCHOR_INTERVAL_MS = 60_000;

export interface AnchorTarget {
  /** The log's current head entry, or null when the log is empty. */
  head: ActionEntry | null;
}

export interface ScheduledAnchoringOptions {
  /** Where the head is published. */
  anchor: Anchor;
  /** The DID whose actions these are. */
  did: string;
  /** How to read the log's current head. Called on every fire, so it sees appends made since the last one. */
  read: () => AnchorTarget;
  /** How often to anchor. Defaults to `DEFAULT_ANCHOR_INTERVAL_MS`. */
  intervalMs?: number;
  /** The clock the anchor's instant comes from. Defaults to the real one; a test passes its own. */
  now?: () => Date;
  /** What to do when a write throws. Defaults to rethrowing nothing and keeping the timer alive. */
  onError?: (error: unknown) => void;
}

/**
 * The head and length the last successful anchor named, so a fire with nothing new can be skipped.
 *
 * The length is the entry's `seq` plus one, which is how many entries the log had: `appendAnchoredAction` uses
 * the same arithmetic, so an anchor written by either path covers the same thing.
 */
export interface AnchoredHead {
  head: string;
  length: number;
}

export class ScheduledAnchoring {
  private readonly options: ScheduledAnchoringOptions;
  private timer: ReturnType<typeof setInterval> | null = null;
  private last: AnchoredHead | null = null;
  private writes = 0;

  constructor(options: ScheduledAnchoringOptions) {
    this.options = options;
  }

  /** What the last successful write named, or null when nothing has been anchored yet. */
  get anchored(): AnchoredHead | null {
    return this.last;
  }

  /** How many writes this scheduler has made. A fire that finds nothing new does not count. */
  get writeCount(): number {
    return this.writes;
  }

  /**
   * Anchor the head now, unless it is the head that was last anchored.
   *
   * Returns the receipt, or null when there was nothing new to publish - an empty log, or one whose head has
   * not moved since the last write.
   */
  async anchorIfMoved(): Promise<AnchorReceipt | null> {
    const head = this.options.read().head;
    if (head === null) return null;
    const next: AnchoredHead = { head: head.hash, length: head.seq + 1 };
    if (this.last !== null && this.last.head === next.head && this.last.length === next.length) return null;
    const at = (this.options.now ?? (() => new Date()))();
    const receipt = await anchorActionLogHead(this.options.anchor, {
      did: this.options.did,
      head: next.head,
      length: next.length,
      at: at.toISOString(),
    });
    this.last = next;
    this.writes += 1;
    return receipt;
  }

  /** Anchor the current head whether or not it moved: a heartbeat, on purpose. */
  async anchorHead(): Promise<AnchorReceipt | null> {
    const head = this.options.read().head;
    if (head === null) return null;
    const at = (this.options.now ?? (() => new Date()))();
    const receipt = await anchorActionLogHead(this.options.anchor, {
      did: this.options.did,
      head: head.hash,
      length: head.seq + 1,
      at: at.toISOString(),
    });
    this.last = { head: head.hash, length: head.seq + 1 };
    this.writes += 1;
    return receipt;
  }

  /**
   * Start the timer.
   *
   * The timer does not keep the process alive on its own: a registry that has finished its work should exit
   * rather than sit on an interval nobody stopped. `stop` clears it, and `start` twice is a no-op rather than
   * two timers.
   */
  start(): void {
    if (this.timer !== null) return;
    const interval = this.options.intervalMs ?? DEFAULT_ANCHOR_INTERVAL_MS;
    this.timer = setInterval(() => {
      void this.anchorIfMoved().catch((error: unknown) => {
        if (this.options.onError !== undefined) this.options.onError(error);
      });
    }, interval);
    this.timer.unref?.();
  }

  /** Stop the timer. A write already in flight is not cancelled. */
  stop(): void {
    if (this.timer === null) return;
    clearInterval(this.timer);
    this.timer = null;
  }
}
