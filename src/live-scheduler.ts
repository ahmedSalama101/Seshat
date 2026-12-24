// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The clock that fires the live refresh (R-093).
 *
 * `live-refresh.ts` answers when a refresh is due and what the next layer is. It cannot run a clock, and
 * until now nothing did: the layer was only as fresh as whatever scheduler an operator happened to have
 * outside this repository. This is that scheduler, in the repository, so the mechanism R-093 asks for is
 * complete and an operator's job is to run it rather than to write it.
 *
 * **What it does.** On every tick it asks each target for its C7 layer, refreshes the ones whose window
 * has closed, and hands the new layer back through `onRefreshed`. A refresh that throws is reported
 * through `onFailed` and does not stop the others: one monitor's bad reading is not a reason to let every
 * other layer go stale.
 *
 * **What it refuses.** A clock that steps backwards. The refresher's timestamp comes from the clock, and a
 * clock that went back would either produce a rollback (which `refreshed` refuses anyway) or, worse, a
 * timestamp earlier than the layer it replaces that still reads as fresh to a verifier comparing against
 * its own clock. The scheduler stops rather than spinning on a clock it cannot trust, and says so.
 *
 * **What it does not do.** It does not decide whether a layer *should* be refreshed: `isRefreshDue` does
 * that, and a target whose layer is inside its window is left alone. It does not sign anything by itself:
 * `refresh` is the caller's, because the key that signs C7 belongs to the party the papers give that layer
 * to, not to this loop.
 */

import { PassportError } from "./issue.js";
import { isRefreshDue, refreshed, type C7Update } from "./live-refresh.js";
import type { C7LiveOperational } from "./types.js";

/** One live layer the scheduler keeps fresh. */
export interface LiveRefreshTarget {
  /** What the caller calls it: a DID, a monitor's name, anything stable. */
  id: string;
  /** The layer as it stands. The scheduler replaces it with what `refresh` returns. */
  layer: C7LiveOperational;
  /** What the refresh should change. Omitted means the layer is re-stamped with its own figures. */
  update?: C7Update;
}

export interface LiveRefreshSchedulerOptions {
  /** The layers to keep fresh, read on every tick so a target can be added or dropped. */
  targets: () => readonly LiveRefreshTarget[];
  /**
   * Produce the next layer. The scheduler passes what it decided is due and the instant; the caller
   * signs it with the key that layer belongs to. Returning the layer without signing it would be a
   * refresh nobody can verify, so this is where an implementation signs.
   */
  refresh: (target: LiveRefreshTarget, next: C7LiveOperational) => Promise<C7LiveOperational> | C7LiveOperational;
  /** The clock. Every timestamp the scheduler writes comes from here and nowhere else. */
  now: () => Date;
  /** How often to look for due layers. The window is five minutes, so a minute is fine-grained enough. */
  intervalMs?: number;
  /** Called with the new layer once `refresh` has produced it. */
  onRefreshed?: (id: string, layer: C7LiveOperational) => void;
  /** Called when a refresh throws. The scheduler carries on with the other targets. */
  onFailed?: (id: string, error: unknown) => void;
}

export interface TickReport {
  /** The instant the tick was for. */
  at: string;
  /** Targets that were due and came back refreshed. */
  refreshed: { id: string; layer: C7LiveOperational }[];
  /** Targets that were due and whose refresh threw. */
  failed: { id: string; error: string }[];
  /** Targets that were inside their window and were left alone. */
  skipped: string[];
}

export class LiveRefreshScheduler {
  private readonly options: LiveRefreshSchedulerOptions;
  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;
  private lastTickAt: number | null = null;
  /**
   * The layer this loop last produced, by target id. A caller that forgets to write the new layer back
   * into its own state would otherwise have it refreshed again on the next tick, signing the same claim
   * twice with nothing to show for it; remembering it here makes the loop safe whatever the caller does.
   */
  private readonly produced = new Map<string, C7LiveOperational>();
  /** Set when the clock was seen going backwards: the scheduler refuses to run again until it is reset. */
  private stoppedBecause: string | null = null;

  constructor(options: LiveRefreshSchedulerOptions) {
    this.options = options;
  }

  /** Why the scheduler stopped on its own, or null. A clock that stepped backwards is the only cause. */
  get halted(): string | null {
    return this.stoppedBecause;
  }

  /**
   * One pass: refresh what is due, report what is not, and refuse a clock that went backwards.
   *
   * `at` exists so a test - or an operator replaying a window - can drive a tick without waiting for the
   * timer. It is not a way to write a timestamp: the value still has to come from `options.now`, and this
   * argument must equal it, or the tick is refused.
   */
  async tick(at: Date = this.options.now()): Promise<TickReport> {
    const clock = this.options.now();
    if (at.getTime() !== clock.getTime()) {
      throw new PassportError(
        `a tick is for the instant the clock says: asked for ${at.toISOString()} while the clock reads ${clock.toISOString()}`,
      );
    }
    if (this.stoppedBecause !== null) {
      throw new PassportError(`this scheduler halted: ${this.stoppedBecause}`);
    }
    if (this.lastTickAt !== null && clock.getTime() < this.lastTickAt) {
      this.stoppedBecause = `the clock went backwards, from ${new Date(this.lastTickAt).toISOString()} to ${clock.toISOString()}: a refresh stamped by it would look fresher than the layer it replaces`;
      this.stop();
      throw new PassportError(this.stoppedBecause);
    }
    this.lastTickAt = clock.getTime();

    const report: TickReport = { at: clock.toISOString(), refreshed: [], failed: [], skipped: [] };
    for (const target of this.options.targets()) {
      const produced = this.produced.get(target.id);
      const current =
        produced !== undefined && Date.parse(produced.timestamp) > Date.parse(target.layer.timestamp) ? produced : target.layer;
      if (!isRefreshDue(current, clock)) {
        report.skipped.push(target.id);
        continue;
      }
      try {
        const next = refreshed(current, target.update ?? {}, clock);
        const signed = await this.options.refresh(target, next);
        this.produced.set(target.id, signed);
        report.refreshed.push({ id: target.id, layer: signed });
        this.options.onRefreshed?.(target.id, signed);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        report.failed.push({ id: target.id, error: message });
        this.options.onFailed?.(target.id, error);
      }
    }
    return report;
  }

  /** Start ticking. Idempotent: a second call does nothing, so a supervisor cannot double the rate. */
  start(): void {
    if (this.timer !== null) return;
    if (this.stoppedBecause !== null) throw new PassportError(`this scheduler halted: ${this.stoppedBecause}`);
    this.running = true;
    this.timer = setInterval(() => {
      if (!this.running) return;
      void this.tick().catch((error: unknown) => {
        // A failed tick is reported, not thrown into the timer: an unhandled rejection would take the
        // process down and stop every other layer with it.
        this.options.onFailed?.("<tick>", error);
      });
    }, this.options.intervalMs ?? 60_000);
    this.timer.unref();
  }

  /** Stop ticking. A tick in flight finishes; the next one does not start. */
  stop(): void {
    this.running = false;
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }
}

/** A scheduler over one set of targets, for the common case where there is nothing to configure. */
export function startLiveRefresh(options: LiveRefreshSchedulerOptions): LiveRefreshScheduler {
  const scheduler = new LiveRefreshScheduler(options);
  scheduler.start();
  return scheduler;
}
